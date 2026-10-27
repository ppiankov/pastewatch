#!/usr/bin/env bash
# WO-731@v2: one publisher keeps release writes, downgrade refusal and verification on the same path.
# The API base is a contents endpoint; the optional writer executable receives URL and JSON_FILE.
# --render TAG DIRECTORY and --metadata FILE never access the tap.
set -euo pipefail

python3 - "$@" <<'PY'
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ASSETS = ("pastewatch-cli", "pastewatch-cli-linux-amd64", "pastewatch-cli-linux-arm64")
API_BASE = "https://api.github.com/repos/ppiankov/homebrew-tap/contents"
RELEASE_BASE = "https://github.com/ppiankov/pastewatch/releases/download"
API_TIMEOUT_SECONDS = 60
HASH_CHUNK_BYTES = 1024 * 1024
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


# WO-731@v2: failures name the publication check without printing credentials or API response bodies.
class PublicationError(Exception):
    pass


# WO-731@v2: SemVer precedence must not depend on lexical ordering or machine-sized integers.
def semver(version):
    match = SEMVER.fullmatch(version)
    if not match:
        raise PublicationError("invalid semantic version")
    prerelease = match[4].split(".") if match[4] else None
    if prerelease and any(part.isdigit() and len(part) > 1 and part[0] == "0" for part in prerelease):
        raise PublicationError("invalid semantic version")
    return tuple(int(match[index]) for index in (1, 2, 3)), prerelease


# WO-731@v2: equal precedence permits same-tag repair while older stable or prerelease versions never overwrite.
def is_older(new, published):
    new_core, new_pre = semver(new)
    old_core, old_pre = semver(published)
    if new_core != old_core:
        return new_core < old_core
    if new_pre is None or old_pre is None:
        return new_pre is not None and old_pre is None
    for left, right in zip(new_pre, old_pre):
        if left == right:
            continue
        if left.isdigit() and right.isdigit():
            return int(left) < int(right)
        if left.isdigit() != right.isdigit():
            return left.isdigit()
        return left < right
    return len(new_pre) < len(old_pre)


# WO-731@v2: bind literal metadata to its OS/architecture without executing Ruby fetched from the tap.
def cask_metadata(source):
    stack = []
    versions = []
    headers = 0
    fields = {asset: {} for asset in ASSETS}
    for line in source.splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text == 'cask "pastewatch" do':
            headers += 1
        if text.endswith(" do"):
            stack.append(text[:-3])
            continue
        if text == "end":
            if not stack:
                raise PublicationError("invalid cask structure")
            stack.pop()
            continue
        match = re.fullmatch(r'(version|sha256|url)\s+("(?:[^"\\]|\\.)*"),?', text)
        if not match:
            continue
        field, value = match[1], json.loads(match[2])
        if field == "version":
            versions.append(value)
            continue
        if "on_macos" in stack and "on_linux" not in stack:
            asset = ASSETS[0]
        elif "on_linux" in stack and ("on_intel" in stack) != ("on_arm" in stack):
            asset = ASSETS[1] if "on_intel" in stack else ASSETS[2]
        else:
            raise PublicationError("invalid cask platform metadata")
        if field in fields[asset]:
            raise PublicationError("duplicate cask platform metadata")
        fields[asset][field] = value
    if headers != 1 or stack or len(versions) != 1:
        raise PublicationError("invalid cask version metadata")
    version = versions[0]
    semver(version)
    digests = []
    for asset in ASSETS:
        entry = fields[asset]
        if not re.fullmatch(r"[0-9a-fA-F]{64}", entry.get("sha256", "")):
            raise PublicationError("invalid cask checksum metadata")
        url = entry.get("url", "").replace("#{version}", version)
        if url != f"{RELEASE_BASE}/v{version}/{asset}":
            raise PublicationError("invalid cask asset URL")
        digests.append(entry["sha256"].lower())
    return version, digests


# WO-731@v2: naked containers preserve the existing raw asset names while binary targets keep one installed command.
def render_cask(version, digests):
    return f'''cask "pastewatch" do
  version "{version}"

  on_macos do
    sha256 "{digests[0]}"

    url "{RELEASE_BASE}/v#{{version}}/pastewatch-cli",
        verified: "github.com/ppiankov/pastewatch/"
  end
  on_macos do
    binary "pastewatch-cli", target: "pastewatch-cli"
  end
  on_linux do
    on_arm do
      sha256 "{digests[2]}"
      url "{RELEASE_BASE}/v#{{version}}/pastewatch-cli-linux-arm64",
          verified: "github.com/ppiankov/pastewatch/"
    end
    on_intel do
      sha256 "{digests[1]}"
      url "{RELEASE_BASE}/v#{{version}}/pastewatch-cli-linux-amd64",
          verified: "github.com/ppiankov/pastewatch/"
    end
  end
  on_linux do
    on_arm do
      binary "pastewatch-cli-linux-arm64", target: "pastewatch-cli"
    end
    on_intel do
      binary "pastewatch-cli-linux-amd64", target: "pastewatch-cli"
    end
  end

  name "Pastewatch"
  desc "Sensitive data scanner with deterministic detection and obfuscation"
  homepage "https://github.com/ppiankov/pastewatch"

  livecheck do
    skip "Updated by the release workflow"
  end

  container type: :naked
end
'''


# WO-731@v2: only an observed HTTP 404 permits first publication; transport and authorization errors fail closed.
def fetch_cask(endpoint, allow_missing=False):
    result = subprocess.run(
        ["gh", "api", "--method", "GET", "--include", "-H", "Cache-Control: no-cache",
         f"{endpoint}?ref=main"],
        capture_output=True, timeout=API_TIMEOUT_SECONDS,
    )
    response = re.split(br"\r?\n\r?\n", result.stdout, maxsplit=1)
    status = re.match(br"HTTP/\S+\s+([0-9]{3})\b", response[0])
    if status and int(status[1]) == 404 and allow_missing:
        return None
    if result.returncode or not status or int(status[1]) != 200 or len(response) != 2:
        raise PublicationError("cask lookup failed")
    data = json.loads(response[1])
    if not isinstance(data, dict):
        raise PublicationError("invalid contents API metadata")
    if (data.get("encoding") != "base64"
            or not isinstance(data.get("sha"), str)
            or not re.fullmatch(r"[0-9a-fA-F]{40}", data["sha"])
            or not isinstance(data.get("content"), str)):
        raise PublicationError("invalid contents API metadata")
    encoded = "".join(data["content"].split())
    source = base64.b64decode(encoded, validate=True).decode("utf-8")
    return data["sha"], source


# WO-731@v2: use the observed blob SHA for compare-and-swap and make write failures release failures.
def write_cask(endpoint, payload):
    override = os.environ.get("HOMEBREW_CASK_WRITE_COMMAND")
    command = [override, endpoint, str(payload)] if override else [
        "gh", "api", "--method", "PUT", endpoint, "--input", str(payload),
    ]
    result = subprocess.run(command, capture_output=True, timeout=API_TIMEOUT_SECONDS)
    if result.returncode:
        raise PublicationError("cask write failed")


# WO-731@v2: rendering and metadata inspection are read-only; the normal publication path always requires its token.
def main():
    args = sys.argv[1:]
    if len(args) == 2 and args[0] == "--metadata":
        version, digests = cask_metadata(Path(args[1]).read_text(encoding="utf-8"))
        print("\t".join([version, *digests]))
        return
    render_only = bool(args and args[0] == "--render")
    if render_only:
        args = args[1:]
    if len(args) != 2:
        raise PublicationError("usage: publish-homebrew-cask.sh [--render] TAG ARTIFACT_DIRECTORY")
    if not render_only and not os.environ.get("GH_TOKEN"):
        raise PublicationError("HOMEBREW_TAP_TOKEN is required for cask publication")
    version = args[0][1:] if args[0].startswith("v") else args[0]
    semver(version)
    digests = []
    for asset in ASSETS:
        digest = hashlib.sha256()
        with (Path(args[1]) / asset).open("rb") as stream:
            for block in iter(lambda: stream.read(HASH_CHUNK_BYTES), b""):
                digest.update(block)
        digests.append(digest.hexdigest())
    source = render_cask(version, digests)
    if cask_metadata(source) != (version, digests):
        raise PublicationError("rendered cask metadata mismatch")
    if render_only:
        print(source, end="")
        return
    endpoint = os.environ.get("HOMEBREW_TAP_API_BASE", API_BASE).rstrip("/") + "/Casks/pastewatch.rb"
    published = fetch_cask(endpoint, allow_missing=True)
    if published and is_older(version, cask_metadata(published[1])[0]):
        raise PublicationError("refusing to replace a newer published cask")
    body = {
        "message": f"Update pastewatch cask to v{version}",
        "content": base64.b64encode(source.encode("utf-8")).decode("ascii"),
        "branch": "main",
    }
    if published:
        body["sha"] = published[0]
    with tempfile.TemporaryDirectory(prefix="pastewatch-cask-", dir="/tmp") as scratch:
        payload = Path(scratch) / "payload.json"
        payload.write_text(json.dumps(body), encoding="utf-8")
        write_cask(endpoint, payload)
    readback = fetch_cask(endpoint)
    if not readback or cask_metadata(readback[1]) != (version, digests):
        raise PublicationError("cask read-back mismatch")
    print(f"PASS cask publish {version}")


try:
    main()
# WO-731@v2: publication diagnostics never expose captured API output, payloads or token values.
except PublicationError as error:
    print(f"FAIL {error}", file=sys.stderr)
    sys.exit(1)
except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
    print("FAIL cask publication metadata, file or API operation", file=sys.stderr)
    sys.exit(1)
PY
