#!/usr/bin/env bash
# WO-732@v2: signing stays local while the same gated path owns upload, cask publication and verification.
# Tool overrides: PASTEWATCH_SIGN_{PYTHON,UNAME,CURL,CODESIGN,XCRUN,DITTO,GH,SHASUM,XATTR,BASH}.
# WO-734@v1: PASTEWATCH_SIGN_SLEEP replaces backoff waits in fixtures without changing retry policy.
# WO-735@v1: PASTEWATCH_SIGN_{HDIUTIL,SPCTL} keep app packaging and assessment injectable.
# PASTEWATCH_SIGN_{PUBLISHER,VERIFIER,VERSION_COMMAND} accept executable paths, never shell strings.
set -euo pipefail
# WO-732@v2: built-in path resolution keeps every external process behind an injectable seam.
script_path=${BASH_SOURCE[0]}
script_dir=${script_path%/*}
[[ $script_dir != "$script_path" ]] || script_dir=.
repo_root=$(cd "$script_dir/.." && pwd)

"${PASTEWATCH_SIGN_PYTHON:-python3}" - "$repo_root" "$@" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

REPOSITORY = "ppiankov/pastewatch"
ASSETS = ("pastewatch-cli", "pastewatch-cli-linux-amd64", "pastewatch-cli-linux-arm64")
COMMAND_TIMEOUT_SECONDS = 300
NOTARIZATION_TIMEOUT_SECONDS = 3600
# WO-734@v1: release download and metadata propagation get bounded backoff after the single upload.
VERIFICATION_RETRY_DELAYS_SECONDS = (15, 30, 60, 60)
HASH_CHUNK_BYTES = 1024 * 1024
QUARANTINE_FLAGS = "0081"


# WO-732@v2: phase-only failures never expose tokens, certificate diagnostics or captured command output.
class SigningError(Exception):
    pass


# WO-732@v2: executable-path seams let fixtures exercise every phase without invoking signing services.
def tool(name):
    executable = os.environ.get("PASTEWATCH_SIGN_" + name.upper(), name)
    if not executable or not shutil.which(executable):
        raise SigningError("required tool unavailable: " + name)
    return executable


# WO-734@v1: flushed phase names show liveness without exposing command arguments or captured diagnostics.
def progress(phase):
    print("START " + phase, file=sys.stderr, flush=True)


# WO-732@v2: captured output and bounded waits keep failed external operations from leaking credentials or hanging.
# WO-734@v1: only public download progress and verifier diagnostics bypass capture.
def run(command, phase, timeout=COMMAND_TIMEOUT_SECONDS, *, passthrough=False, download_progress=False):
    result = subprocess.run(
        command, stdout=None if passthrough else subprocess.PIPE,
        stderr=None if passthrough or download_progress else subprocess.PIPE,
        text=True, timeout=timeout,
    )
    if result.returncode:
        raise SigningError(phase)
    return result


# WO-732@v2: publisher and verifier overrides replace whole executables, not fragments evaluated by a shell.
def run_script(name, arguments, repo):
    override = os.environ.get("PASTEWATCH_SIGN_" + name)
    if override:
        if not shutil.which(override):
            raise SigningError("required script unavailable: " + name.lower())
        command = [override]
    else:
        script = "publish-homebrew-cask.sh" if name == "PUBLISHER" else "verify-release.sh"
        command = [tool("bash"), str(repo / "scripts" / script)]
    # WO-734@v1: the verifier owns public PASS/FAIL detail while publisher output remains private.
    return run([*command, *arguments], name.lower(), passthrough=name == "VERIFIER")


# WO-734@v1: retry only the read-only proof so propagation lag cannot repeat release mutations.
def verify_release(version, repo):
    attempts = len(VERIFICATION_RETRY_DELAYS_SECONDS) + 1
    for attempt in range(1, attempts + 1):
        progress(f"verify (attempt {attempt} of {attempts})")
        try:
            run_script("VERIFIER", [version], repo)
            return
        except (SigningError, subprocess.TimeoutExpired):
            if attempt == attempts:
                raise SigningError("verifier") from None
        delay = VERIFICATION_RETRY_DELAYS_SECONDS[attempt - 1]
        print(f"Retry verify in {delay} seconds", file=sys.stderr, flush=True)
        run([tool("sleep"), str(delay)], "verification retry wait")


# WO-732@v2: downloaded bytes must agree with published checksums before any signing changes them.
def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(HASH_CHUNK_BYTES), b""):
            result.update(block)
    return result.hexdigest()


# WO-735@v1: every signed artifact uses the same Developer ID proof, with deep verification only for bundles.
def check_signature(target, label="", *, deep=False, runtime=True):
    prefix = label + " " if label else ""
    arguments = ["--verify", *(["--deep"] if deep else []), "--strict", str(target)]
    run([tool("codesign"), *arguments], prefix + "signature verification")
    details = run([tool("codesign"), "-dvvv", str(target)], prefix + "signature details")
    signature = details.stdout + details.stderr
    if not re.search(r"(?m)^Authority=Developer ID Application:", signature):
        raise SigningError(prefix + "Developer ID Application signature is required")
    if runtime and not re.search(r"\bflags=0x[0-9a-fA-F]+\([^)]*\bruntime\b[^)]*\)", signature):
        raise SigningError(prefix + "hardened runtime flag is required")


# WO-735@v1: all submissions require an Accepted verdict without exposing notary JSON.
def notarize(target, profile, phase):
    submission = run(
        [tool("xcrun"), "notarytool", "submit", str(target), "--keychain-profile", profile,
         "--wait", "--output-format", "json"],
        phase, timeout=NOTARIZATION_TIMEOUT_SECONDS,
    )
    if json.loads(submission.stdout).get("status") != "Accepted":
        raise SigningError(phase + " was not Accepted")


# WO-735@v1: fresh staging preserves the downloaded bundle and keeps every GUI proof before remote mutations.
def prepare_app_assets(work, app_assets, identity, profile):
    zip_name, dmg_name, gui_name = app_assets
    with tempfile.TemporaryDirectory(prefix="pastewatch-app-", dir=work) as directory:
        staging = Path(directory)
        app = staging / "Pastewatch.app"
        progress("app extraction")
        run([tool("ditto"), "-x", "-k", str(work / zip_name), str(staging)], "app extraction")
        executable = app / "Contents" / "MacOS" / "Pastewatch"
        if not executable.is_file() or not (app / "Contents" / "Info.plist").is_file():
            raise SigningError("app bundle layout")
        for target, phase in ((executable, "app executable sign"), (app, "app bundle sign")):
            progress(phase)
            run([tool("codesign"), "--force", "--sign", identity, "--options", "runtime",
                 "--timestamp", str(target)], phase)
        progress("app signature check")
        check_signature(app, "app", deep=True)

        progress("app notarize (can take minutes)")
        archive = staging / "Pastewatch-notary.zip"
        run([tool("ditto"), "-c", "-k", "--keepParent", str(app), str(archive)], "app notarization archive")
        notarize(archive, profile, "app notarization")
        progress("app staple")
        run([tool("xcrun"), "stapler", "staple", str(app)], "app staple")
        progress("app ZIP")
        run([tool("ditto"), "-c", "-k", "--keepParent", str(app), str(work / zip_name)], "app ZIP")

        # WO-735@v1: identical image arguments preserve the release workflow's bundle-root layout and UDZO format.
        progress("app DMG")
        dmg = work / dmg_name
        run([tool("hdiutil"), "create", "-volname", "Pastewatch", "-srcfolder", str(app),
             "-ov", "-format", "UDZO", str(dmg)], "app DMG")
        progress("DMG sign")
        run([tool("codesign"), "--force", "--sign", identity, "--timestamp", str(dmg)], "DMG sign")
        progress("DMG signature check")
        check_signature(dmg, "DMG", runtime=False)
        progress("DMG notarize (can take minutes)")
        notarize(dmg, profile, "DMG notarization")
        progress("DMG staple")
        run([tool("xcrun"), "stapler", "staple", str(dmg)], "DMG staple")

        # WO-735@v1: the standalone GUI executable needs its own signature and notarization, but cannot be stapled.
        gui = work / gui_name
        progress("GUI sign")
        run([tool("codesign"), "--force", "--sign", identity, "--options", "runtime",
             "--timestamp", str(gui)], "GUI sign")
        progress("GUI signature check")
        check_signature(gui, "GUI")
        progress("GUI notarize (can take minutes)")
        gui_archive = staging / "pastewatch.zip"
        run([tool("ditto"), "-c", "-k", "--keepParent", str(gui), str(gui_archive)], "GUI notarization archive")
        notarize(gui_archive, profile, "GUI notarization")

        # WO-735@v1: successful tool exits alone cannot replace Gatekeeper's explicit notarized-app verdict.
        progress("app Gatekeeper check")
        assessment = run([tool("spctl"), "-a", "-vv", "-t", "exec", str(app)], "app Gatekeeper check")
        if not re.search(r"(?m)^source=Notarized Developer ID\s*$", assessment.stdout + assessment.stderr):
            raise SigningError("app Gatekeeper notarized Developer ID is required")
        progress("DMG Gatekeeper check")
        run([tool("spctl"), "-a", "-vv", "-t", "open", "--context", "context:primary-signature",
             str(dmg)], "DMG Gatekeeper check")


# WO-735@v1: every replaced macOS asset publishes a checksum for its final signed or stapled bytes.
def write_checksum(asset, work):
    checksum = run([tool("shasum"), "-a", "256", asset], "signed checksum " + asset).stdout.split()
    if len(checksum) != 2 or checksum[1] != asset or checksum[0].lower() != digest(work / asset):
        raise SigningError("signed checksum mismatch " + asset)
    (work / (asset + ".sha256")).write_text(checksum[0].lower() + "  " + asset + "\n", encoding="utf-8")


# WO-732@v2: the operator path preserves repository-account context and keeps publication behind all proofs.
def main():
    # WO-734@v1: even preflight starts visibly before any potentially slow external lookup.
    progress("preflight")
    if len(sys.argv) != 3 or not re.fullmatch(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", sys.argv[2]):
        raise SigningError("usage: sign-macos-release.sh TAG")
    repo = Path(sys.argv[1]).resolve()
    version = sys.argv[2].removeprefix("v")
    tag = "v" + version
    if run([tool("uname"), "-s"], "host check").stdout.strip() != "Darwin":
        raise SigningError("macOS is required")
    identity = os.environ.get("APP_ID", "").strip()
    if not identity:
        raise SigningError("APP_ID is required")
    profile = os.environ.get("NOTARY_PROFILE", "").strip()
    if not profile:
        raise SigningError("NOTARY_PROFILE is required")
    # WO-734@v1: validate the injectable wait command before any signing or remote mutation.
    # WO-735@v1: missing app tools must refuse before signing starts, never fall back after an upload.
    for name in ("curl", "codesign", "xcrun", "ditto", "gh", "shasum", "xattr", "sleep", "hdiutil", "spctl"):
        tool(name)
    if not run([tool("xcrun"), "--find", "notarytool"], "notarytool unavailable").stdout.strip():
        raise SigningError("notarytool unavailable")
    work = Path(os.environ.get("PASTEWATCH_SIGN_DIR", str(Path.cwd()))).expanduser().resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.chdir(work)
    token = os.environ.get("GH_TOKEN", "").strip()
    if not token:
        auth = subprocess.run(
            [tool("gh"), "auth", "token"], capture_output=True, text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
        )
        token = auth.stdout.strip() if auth.returncode == 0 else ""
    if not token:
        raise SigningError("GH_TOKEN or gh auth token is required before signing")
    os.environ["GH_TOKEN"] = token

    # WO-732@v2: all three binaries are verified, so cask publication cannot bless stale Linux artifacts.
    base = "https://github.com/" + REPOSITORY + "/releases/download/" + tag
    # WO-735@v1: all app downloads are verified before the first signing operation.
    app_assets = (f"Pastewatch-{tag}.zip", f"Pastewatch-{tag}.dmg", "pastewatch")
    for asset in (*ASSETS, *app_assets):
        for filename in (asset, asset + ".sha256"):
            # WO-734@v1: public asset progress stays live while curl writes binary bytes only to disk.
            progress("download " + filename)
            run([tool("curl"), "-fL", "--output", filename, base + "/" + filename],
                "download " + filename, download_progress=True)
        # WO-734@v1: each downloaded asset has a separate visible checksum proof.
        progress("published checksum " + asset)
        checksum = (work / (asset + ".sha256")).read_text(encoding="utf-8").split()
        if not checksum or not re.fullmatch(r"[0-9a-fA-F]{64}", checksum[0]) or digest(work / asset) != checksum[0].lower():
            raise SigningError("published checksum " + asset)

    # WO-732@v2: signing success alone is insufficient without a Developer ID chain and hardened runtime.
    binary = work / "pastewatch-cli"
    # WO-734@v1: signing and its independent signature proof are distinct visible phases.
    progress("sign")
    run([tool("codesign"), "--force", "--sign", identity, "--options", "runtime", "--timestamp", str(binary)], "sign")
    # WO-734@v1: signature diagnostics remain captured behind a value-free phase label.
    progress("signature check")
    # WO-735@v1: the CLI retains the same signature proof as the newly signed GUI artifacts.
    check_signature(binary)

    # WO-732@v2: parse the notarization verdict rather than treating a successful submission as acceptance.
    # WO-734@v1: a long notary wait is expected and never requires replaying its private JSON.
    progress("notarize (can take minutes)")
    archive = work / "pastewatch-cli.zip"
    run([tool("ditto"), "-c", "-k", "--keepParent", str(binary), str(archive)], "notarization archive")
    # WO-735@v1: the shared notary verdict preserves the CLI's existing fail-closed requirement.
    notarize(archive, profile, "notarization")

    # WO-732@v2: a quarantined execution proves the downloadable CLI works before remote assets can change.
    # WO-734@v1: the final local execution proof is visible before any upload begins.
    progress("quarantine run")
    quarantine = work / "quarantine" / "pastewatch-cli"
    quarantine.parent.mkdir(exist_ok=True)
    shutil.copy2(binary, quarantine)
    quarantine.chmod(quarantine.stat().st_mode | 0o111)
    attribute = f"{QUARANTINE_FLAGS};{int(time.time()):x};pastewatch;"
    run([tool("xattr"), "-w", "com.apple.quarantine", attribute, str(quarantine)], "quarantine attribute")
    runner = os.environ.get("PASTEWATCH_SIGN_VERSION_COMMAND")
    command = [runner, str(quarantine), "version"] if runner else [str(quarantine), "version"]
    proof = run(command, "quarantine run")
    expected_version = "pastewatch-cli " + version
    if proof.stdout not in (expected_version, expected_version + "\n"):
        raise SigningError("quarantine version mismatch")

    # WO-732@v2: publish checksums for the signed bytes, never the original ad-hoc-signed download.
    # WO-735@v1: app proofs and final checksums complete before the single upload of all macOS assets.
    prepare_app_assets(work, app_assets, identity, profile)
    progress("release checksums")
    mutable_assets = ("pastewatch-cli", *app_assets)
    for asset in mutable_assets:
        write_checksum(asset, work)
    upload_files = [name for asset in mutable_assets for name in (asset, asset + ".sha256")]
    # WO-734@v1: remote mutations get phase labels without exposing captured authentication output.
    progress("upload")
    run(
        # WO-735@v1: CLI and GUI replacements share one remote mutation after every local proof passes.
        [tool("gh"), "release", "upload", tag, *upload_files,
         "--clobber", "-R", REPOSITORY],
        "upload",
    )
    # WO-734@v1: publication still follows the upload exactly once, before read-only verification retries.
    progress("publish cask")
    run_script("PUBLISHER", [tag, str(work)], repo)
    verify_release(version, repo)
    print("PASS signed macOS release " + tag)


try:
    main()
# WO-732@v2: refusal text names the failed proof and never replays sensitive command output.
except SigningError as error:
    print("FAIL " + str(error), file=sys.stderr)
    sys.exit(1)
except (OSError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
    print("FAIL signing file, metadata or command operation", file=sys.stderr)
    sys.exit(1)
PY
