#!/usr/bin/env bash
# WO-731@v2: exercise the production publisher with fixtures that cannot reach or write the real tap.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)

python3 - "$repo_root" <<'PY'
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PUBLISHER = Path(sys.argv[1]) / "scripts/publish-homebrew-cask.sh"
ASSETS = ("pastewatch-cli", "pastewatch-cli-linux-amd64", "pastewatch-cli-linux-arm64")
FAKE_API = r'''#!/usr/bin/env python3
# WO-731@v2: a filesystem-backed contents API rejects every endpoint outside the fixture namespace.
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys

args = sys.argv[1:]
state_path = Path(os.environ["CASK_FIXTURE_STATE"])
state = json.loads(state_path.read_text())
writer = Path(sys.argv[0]).name == "write-cask"
if writer:
    method, endpoint, payload_path = "PUT", args[0], args[1]
else:
    if not args or args[0] != "api":
        sys.exit(90)
    method = args[args.index("--method") + 1]
    endpoint = next((arg for arg in args if arg.startswith("fixture://")), "")
    payload_path = args[args.index("--input") + 1] if "--input" in args else None
if endpoint.split("?")[0] != "fixture://tap/contents/Casks/pastewatch.rb":
    sys.exit(91)
if method == "GET":
    state["reads"] += 1
    status = state.get("read_status", 200 if state["source"] else 404)
    source = state["source"]
    if state.get("mismatch") and state["reads"] > 1:
        if state["mismatch"] == "swap":
            source = source.replace(state["digests"][1], "PLACEHOLDER")
            source = source.replace(state["digests"][2], state["digests"][1])
            source = source.replace("PLACEHOLDER", state["digests"][2])
        elif state["mismatch"] == "version":
            source = re.sub(r'(?m)^  version "[^"]+"$', '  version "0.0.0"', source)
        else:
            source = source.replace(state["digests"][0], "f" * 64)
    response = {"message": "fixture response"}
    if status == 200:
        response = {
            "sha": hashlib.sha1(source.encode()).hexdigest(),
            "encoding": "base64",
            "content": base64.encodebytes(source.encode()).decode(),
        }
    state_path.write_text(json.dumps(state))
    print(f"HTTP/2.0 {status} Fixture\r\nContent-Type: application/json\r\n\r")
    print(json.dumps(response))
    sys.exit(0 if status == 200 else 1)
if method != "PUT":
    sys.exit(92)
state["attempts"] += 1
payload = json.loads(Path(payload_path).read_text())
old_sha = hashlib.sha1(state["source"].encode()).hexdigest() if state["source"] else None
if state.get("write_failure") or payload.get("sha") != old_sha:
    state_path.write_text(json.dumps(state))
    sys.exit(1)
state["writes"] += 1
state["source"] = base64.b64decode(payload["content"]).decode()
state["payload"] = payload
state_path.write_text(json.dumps(state))
'''


# WO-731@v2: positive paths and precise failure reasons prevent a broken publisher from passing negative tests vacuously.
class CaskPublishTests(unittest.TestCase):
    # WO-731@v2: every case owns its API, token fixture and artifacts; no operator configuration is used.
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="pastewatch-cask-test-", dir="/tmp")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.artifacts = self.root / "release"
        self.artifacts.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state_path = self.root / "state.json"
        self.digests = []
        for index, asset in enumerate(ASSETS):
            content = f"synthetic artifact {index}\n".encode()
            (self.artifacts / asset).write_bytes(content)
            self.digests.append(hashlib.sha256(content).hexdigest())
        for name in ("gh", "write-cask"):
            executable = self.bin / name
            executable.write_text(FAKE_API)
            executable.chmod(0o755)
        self.env = os.environ.copy()
        self.env.update({
            "PATH": str(self.bin) + os.pathsep + self.env.get("PATH", ""),
            "GH_TOKEN": "".join(("fixture", "-", "token")),
            "HOMEBREW_TAP_API_BASE": "fixture://tap/contents",
            "HOMEBREW_CASK_WRITE_COMMAND": str(self.bin / "write-cask"),
            "CASK_FIXTURE_STATE": str(self.state_path),
        })
        self.save_state(None)

    # WO-731@v2: fixture state records attempted writes separately from successful updates.
    def save_state(self, source, **overrides):
        state = {
            "source": source, "reads": 0, "attempts": 0, "writes": 0,
            "digests": self.digests,
        }
        state.update(overrides)
        self.state_path.write_text(json.dumps(state))

    # WO-731@v2: subprocess capture keeps fixture contents and synthetic token values out of test diagnostics.
    def publish(self, version="0.44.3", render=False):
        args = ["bash", str(PUBLISHER)]
        if render:
            args.append("--render")
        return subprocess.run(
            [*args, "v" + version, str(self.artifacts)], env=self.env,
            capture_output=True, text=True, timeout=15,
        )

    # WO-731@v2: published fixtures use the real renderer so stale checks consume the production format.
    def rendered(self, version="0.44.3"):
        result = self.publish(version, render=True)
        self.assertEqual(result.returncode, 0, "fixture rendering failed")
        return result.stdout

    # WO-731@v2: inspect metadata only; never print response bodies or environment values.
    def state(self):
        return json.loads(self.state_path.read_text())

    # WO-731@v2: a missing publication token must fail before any API call.
    def test_missing_token_fails_without_io(self):
        self.env.pop("GH_TOKEN")
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HOMEBREW_TAP_TOKEN is required", result.stderr)
        self.assertEqual(self.state()["reads"], 0)
        self.assertEqual(self.state()["attempts"], 0)

    # WO-731@v2: a failed PUT cannot become a successful release through warning-only handling.
    def test_write_failure_is_nonzero(self):
        self.save_state(None, write_failure=True)
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cask write failed", result.stderr)
        self.assertEqual(self.state()["attempts"], 1)
        self.assertEqual(self.state()["writes"], 0)

    # WO-731@v2: an older tag rerun may not replace the published newer version.
    def test_newer_published_version_refuses_without_write(self):
        self.save_state(self.rendered("0.50.0"))
        result = self.publish("0.44.3")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("newer published cask", result.stderr)
        self.assertEqual(self.state()["attempts"], 0)

    # WO-731@v2: equal versions may repair the cask and must include the observed blob SHA.
    def test_equal_version_rewrites(self):
        source = self.rendered()
        self.save_state(source)
        result = self.publish()
        self.assertEqual(result.returncode, 0)
        state = self.state()
        self.assertEqual(state["writes"], 1)
        self.assertEqual(state["reads"], 2)
        self.assertEqual(state["payload"]["sha"], hashlib.sha1(source.encode()).hexdigest())
        self.assertEqual(state["source"], source)

    # WO-731@v2: read-back checks bind platform checksums rather than trusting a successful PUT.
    def test_readback_mismatch_is_nonzero(self):
        self.save_state(None, mismatch=True)
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("read-back mismatch", result.stderr)
        self.assertEqual(self.state()["writes"], 1)

    # WO-731@v2: only an explicit missing-file response permits initial publication without a blob SHA.
    def test_absent_cask_creates_without_sha(self):
        result = self.publish()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.state()["writes"], 1)
        self.assertNotIn("sha", self.state()["payload"])

    # WO-731@v2: authorization and server failures are not evidence that the cask is absent.
    def test_lookup_failures_do_not_write(self):
        for status in (401, 403, 500):
            with self.subTest(status=status):
                self.save_state(None, read_status=status)
                result = self.publish()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("cask lookup failed", result.stderr)
                self.assertEqual(self.state()["attempts"], 0)

    # WO-731@v2: numeric version components must not use lexical comparison.
    def test_numeric_semver_upgrade(self):
        self.save_state(self.rendered("0.9.9"))
        self.assertEqual(self.publish("0.10.0").returncode, 0)

    # WO-731@v2: prerelease precedence and ignored build metadata preserve SemVer downgrade protection.
    def test_prerelease_and_build_precedence(self):
        for published, new, allowed in (
            ("1.0.0", "1.0.0-rc.1", False),
            ("1.0.0-rc.1", "1.0.0", True),
            ("1.0.0-rc.10", "1.0.0-rc.2", False),
            ("0.44.3+build.1", "0.44.3+build.2", True),
        ):
            with self.subTest(allowed=allowed):
                self.save_state(self.rendered(published))
                result = self.publish(new)
                self.assertEqual(result.returncode == 0, allowed)
                self.assertEqual(self.state()["attempts"], int(allowed))

    # WO-731@v2: the default writer is exercised only through the fixture executable and fixture endpoint.
    def test_default_writer_uses_contents_api(self):
        self.env.pop("HOMEBREW_CASK_WRITE_COMMAND")
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.state()["writes"], 1)

    # WO-731@v2: platform URL/checksum association rejects swapped checksums even when the unordered set is unchanged.
    def test_metadata_rejects_swapped_platform_checksums(self):
        self.save_state(None, mismatch="swap")
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("read-back mismatch", result.stderr)

    # WO-731@v2: a successful write must not hide a different version observed on read-back.
    def test_readback_version_mismatch_is_nonzero(self):
        self.save_state(None, mismatch="version")
        result = self.publish()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("read-back mismatch", result.stderr)

    # WO-731@v2: the release verifier consumes this same value-only metadata protocol.
    def test_metadata_mode_reports_ordered_checksums(self):
        fixture = self.root / "pastewatch.rb"
        fixture.write_text(self.rendered())
        result = subprocess.run(
            ["bash", str(PUBLISHER), "--metadata", str(fixture)], env=self.env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip().split("\t"), ["0.44.3", *self.digests])
        self.assertEqual(self.state()["reads"], 0)

    # WO-731@v2: malformed semantic versions must not reach the contents API.
    def test_invalid_version_does_not_write(self):
        result = self.publish("0.044.3")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid semantic version", result.stderr)
        self.assertEqual(self.state()["reads"], 0)

    # WO-732@v2: newly published casks cannot emit Homebrew's deprecated URL parameter.
    def test_render_omits_deprecated_verified_parameter(self):
        self.assertNotIn("verified:", self.rendered())

    # WO-732@v2: the live cask remains readable during the transition away from deprecated parameters.
    def test_metadata_accepts_legacy_verified_urls(self):
        source = self.rendered()
        lines = []
        for line in source.splitlines():
            if line.lstrip().startswith("url "):
                indent = line[:len(line) - len(line.lstrip())]
                lines.extend([line + ",", indent + '    verified: "github.com/ppiankov/pastewatch/"'])
            else:
                lines.append(line)
        fixture = self.root / "legacy.rb"
        fixture.write_text("\n".join(lines) + "\n")
        result = subprocess.run(
            ["bash", str(PUBLISHER), "--metadata", str(fixture)], env=self.env,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip().split("\t"), ["0.44.3", *self.digests])


unittest.main(argv=[sys.argv[0]], verbosity=2)
PY
