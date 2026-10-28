#!/usr/bin/env bash
# WO-732@v2: all release mutations are exercised through fixture executables, without credentials or services.
set -euo pipefail
repo_root=$(cd "$(dirname "$0")/.." && pwd)

python3 - "$repo_root" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SIGNER = Path(sys.argv[1]) / "scripts/sign-macos-release.sh"
ASSETS = ("pastewatch-cli", "pastewatch-cli-linux-amd64", "pastewatch-cli-linux-arm64")
PHASES = ("sign", "notarize", "quarantine_run", "upload", "publish", "verify")
FAKE = r'''#!/usr/bin/env python3
# WO-732@v2: fixture tools never delegate to real signing, notarization, upload or publishing commands.
import hashlib
import json
import os
from pathlib import Path
import sys

config = json.loads(Path(os.environ["SIGN_FIXTURE_CONFIG"]).read_text())
role = Path(sys.argv[0]).name
args = sys.argv[1:]
events = Path(os.environ["SIGN_FIXTURE_EVENTS"])
work = Path.cwd()

# WO-732@v2: the event log records phase names and arguments, never the environment or authentication output.
def record(phase):
    with events.open("a") as stream:
        stream.write(json.dumps({"phase": phase, "args": args, "cwd": str(work)}) + "\n")
    # WO-734@v1: private tool diagnostics must stay captured on successful and failed phases.
    if role in ("codesign", "xcrun", "gh") and config.get("private_diagnostic"):
        print(config["private_diagnostic"], file=sys.stderr)
    if config.get("fail") == phase:
        if config.get("private_diagnostic"):
            print(config["private_diagnostic"])
        sys.exit(1)

if role == "uname":
    record("host")
    print(config.get("host", "Darwin"))
elif role == "curl":
    record("download")
    if "-fL" not in args or "--output" not in args:
        sys.exit(91)
    name = args[args.index("--output") + 1]
    if args[-1] != "https://github.com/ppiankov/pastewatch/releases/download/v0.45.0/" + name:
        sys.exit(92)
    source = Path(os.environ["SIGN_FIXTURE_ARTIFACTS"]) / name
    content = source.read_bytes()
    if config.get("bad_checksum") == name:
        content += b"changed"
    Path(name).write_bytes(content)
    # WO-734@v1: download progress must escape capture without exposing signing-tool output.
    if config.get("download_progress"):
        print("fixture download progress", file=sys.stderr)
elif role == "codesign":
    if "--force" in args:
        record("sign")
        if "--timestamp" not in args or args[args.index("--options") + 1] != "runtime":
            sys.exit(93)
        target = Path(args[-1])
        target.write_bytes(target.read_bytes() + b"\nsigned\n")
    elif "--verify" in args:
        record("signature_verify")
        if "--strict" not in args:
            sys.exit(94)
    elif "-dvvv" in args:
        record("signature_details")
        if config.get("authority", True):
            print("Authority=Developer ID Application: Signing Fixture", file=sys.stderr)
        print("CodeDirectory flags=" + ("0x10000(runtime)" if config.get("runtime", True) else "0x0(none)"), file=sys.stderr)
    else:
        sys.exit(95)
elif role == "xcrun":
    if args == ["--find", "notarytool"]:
        record("notary_lookup")
        print("/fixture/notarytool")
    else:
        record("notarize")
        if args[:2] != ["notarytool", "submit"] or "--wait" not in args:
            sys.exit(96)
        if args[args.index("--output-format") + 1] != "json" or not Path(args[2]).is_file():
            sys.exit(97)
        if config.get("malformed_notary"):
            print("not JSON")
        else:
            print(json.dumps({"status": config.get("status", "Accepted")}))
elif role == "ditto":
    record("archive")
    if args[:3] != ["-c", "-k", "--keepParent"]:
        sys.exit(98)
    Path(args[-1]).write_bytes(b"fixture archive")
elif role == "xattr":
    record("quarantine_attribute")
    if args[:2] != ["-w", "com.apple.quarantine"] or not args[2].startswith("0081;"):
        sys.exit(99)
elif role == "version":
    record("quarantine_run")
    target = Path(args[0])
    if args[1:] != ["version"] or target.parent.name != "quarantine":
        sys.exit(100)
    if not target.stat().st_mode & 0o111 or target.read_bytes() != (work / "pastewatch-cli").read_bytes():
        sys.exit(101)
    print(config.get("version", "pastewatch-cli 0.45.0"))
elif role == "shasum":
    record("checksum")
    if args != ["-a", "256", "pastewatch-cli"]:
        sys.exit(102)
    print(hashlib.sha256(Path(args[-1]).read_bytes()).hexdigest() + "  pastewatch-cli")
elif role == "gh":
    if args == ["auth", "token"]:
        record("auth")
        print(config.get("auth_token", ""))
    else:
        record("upload")
        if args != ["release", "upload", "v0.45.0", "pastewatch-cli", "pastewatch-cli.sha256",
                    "--clobber", "-R", "ppiankov/pastewatch"]:
            sys.exit(103)
        expected = hashlib.sha256(Path("pastewatch-cli").read_bytes()).hexdigest() + "  pastewatch-cli\n"
        if Path("pastewatch-cli.sha256").read_text() != expected:
            sys.exit(104)
elif role == "publisher":
    record("publish")
    if args != ["v0.45.0", str(work)]:
        sys.exit(105)
    for name in ("pastewatch-cli", "pastewatch-cli-linux-amd64", "pastewatch-cli-linux-arm64"):
        if Path(name + ".sha256").read_text().split()[0] != hashlib.sha256(Path(name).read_bytes()).hexdigest():
            sys.exit(106)
elif role == "verifier":
    record("verify")
    if args != ["0.45.0"]:
        sys.exit(107)
    # WO-734@v1: deterministic failures model propagation lag without contacting a release service.
    attempt = sum(json.loads(line)["phase"] == "verify" for line in events.read_text().splitlines())
    if attempt <= config.get("verifier_failures", 0):
        print("FAIL fixture propagation attempt " + str(attempt), file=sys.stderr)
        sys.exit(1)
    sys.stdout.write(config.get("verifier_stdout", "PASS fixture verification\n"))
    sys.stderr.write(config.get("verifier_stderr", ""))
elif role == "sleep":
    # WO-734@v1: backoff tests record delays but never wait in real time.
    record("sleep")
else:
    sys.exit(108)
'''


# WO-732@v2: negative cases assert downstream phases never run, rather than accepting any unrelated failure.
class SignReleaseTests(unittest.TestCase):
    # WO-732@v2: the entire toolchain and all artifacts are temporary and independent of operator configuration.
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="pastewatch-sign-test-", dir="/tmp")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.cwd = self.root / "invocation"
        self.cwd.mkdir()
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        for index, name in enumerate(ASSETS):
            content = f"synthetic artifact {index}\n".encode()
            (self.artifacts / name).write_bytes(content)
            (self.artifacts / (name + ".sha256")).write_text(
                hashlib.sha256(content).hexdigest() + "  " + name + "\n"
            )
        self.config_path = self.root / "fixture.json"
        self.events_path = self.root / "events.jsonl"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = {
            key: value for key, value in os.environ.items()
            if not key.startswith("PASTEWATCH_SIGN_") and key not in ("APP_ID", "GH_TOKEN", "NOTARY_PROFILE")
        }
        # WO-734@v1: every retry uses the zero-wait fixture rather than the host's sleep command.
        for name in ("uname", "curl", "codesign", "xcrun", "ditto", "gh", "shasum", "xattr", "sleep",
                     "publisher", "verifier", "version"):
            executable = self.bin / name
            executable.write_text(FAKE)
            executable.chmod(0o755)
            key = "VERSION_COMMAND" if name == "version" else name.upper()
            self.env["PASTEWATCH_SIGN_" + key] = str(executable)
        self.env.update({
            "PASTEWATCH_SIGN_PYTHON": sys.executable,
            "PASTEWATCH_SIGN_DIR": str(self.root / "work"),
            "APP_ID": "Developer ID Application: Signing Fixture",
            "NOTARY_PROFILE": "fixture-profile",
            "GH_TOKEN": "".join(("fixture", "-", "token")),
            "SIGN_FIXTURE_CONFIG": str(self.config_path),
            "SIGN_FIXTURE_EVENTS": str(self.events_path),
            "SIGN_FIXTURE_ARTIFACTS": str(self.artifacts),
        })
        self.configure()

    # WO-732@v2: each run resets the event history so refusal assertions cannot use stale proof.
    def configure(self, **values):
        self.config_path.write_text(json.dumps(values))
        self.events_path.write_text("")

    # WO-732@v2: capture and a bounded subprocess wait prevent fixture output or regressions from hanging CI.
    def invoke(self):
        return subprocess.run(
            ["bash", str(SIGNER), "v0.45.0"], env=self.env,
            capture_output=True, text=True, timeout=20, cwd=self.cwd,
        )

    # WO-732@v2: inspect only fixture phase metadata, never captured authentication output.
    def events(self):
        return [json.loads(line) for line in self.events_path.read_text().splitlines()]

    # WO-732@v2: failures must name their proof and cannot reach later remote mutations.
    def refused(self, message, forbidden):
        result = self.invoke()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertFalse(any(event["phase"] in forbidden for event in self.events()))

    # WO-732@v2: identity is required before any signing or publication phase.
    def test_missing_identity(self):
        self.env.pop("APP_ID")
        self.refused("APP_ID is required", PHASES)

    # WO-732@v2: a profile must be explicitly chosen before any signing or publication phase.
    def test_missing_notary_profile(self):
        for profile in (None, "", " "):
            with self.subTest(profile=profile):
                self.configure()
                if profile is None:
                    self.env.pop("NOTARY_PROFILE", None)
                else:
                    self.env["NOTARY_PROFILE"] = profile
                self.refused("NOTARY_PROFILE is required", PHASES)

    # WO-732@v2: an empty environment and empty authentication lookup never reach signing.
    def test_empty_token(self):
        self.env["GH_TOKEN"] = ""
        self.refused("GH_TOKEN or gh auth token is required before signing", PHASES)

    # WO-732@v2: authentication fallback runs inside the repository-account work directory.
    def test_authentication_fallback(self):
        self.env.pop("GH_TOKEN")
        self.configure(auth_token="".join(("fixture", "-", "fallback")))
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        event = next(event for event in self.events() if event["phase"] == "auth")
        self.assertEqual(event["cwd"], self.env["PASTEWATCH_SIGN_DIR"])
        self.assertFalse("fixture-fallback" in result.stdout + result.stderr)

    # WO-732@v2: the signing path refuses a non-macOS host without executing mutations.
    def test_non_macos(self):
        self.configure(host="Linux")
        self.refused("macOS is required", PHASES)

    # WO-732@v2: missing required tools cannot be mistaken for completed release proofs.
    def test_missing_tool(self):
        self.env["PASTEWATCH_SIGN_CODESIGN"] = str(self.root / "missing")
        self.refused("required tool unavailable: codesign", PHASES)

    # WO-732@v2: all three published artifact checksums are required before signing.
    def test_checksum_mismatch(self):
        for name in ASSETS:
            with self.subTest(asset=name):
                self.configure(bad_checksum=name)
                self.refused("published checksum " + name, PHASES)

    # WO-732@v2: command failures stop at the first phase instead of publishing incomplete proof.
    def test_external_failures_stop_pipeline(self):
        for phase, message, forbidden in (
            ("download", "download", PHASES),
            ("sign", "sign", PHASES[1:]),
            ("signature_verify", "signature verification", PHASES[1:]),
            ("signature_details", "signature details", PHASES[1:]),
            ("notary_lookup", "notarytool unavailable", PHASES),
            ("archive", "notarization archive", PHASES[1:]),
            ("notarize", "notarization", PHASES[2:]),
            ("quarantine_attribute", "quarantine attribute", PHASES[2:]),
            ("quarantine_run", "quarantine run", PHASES[3:]),
            ("checksum", "signed checksum", PHASES[3:]),
            ("upload", "upload", PHASES[4:]),
            ("publish", "publisher", PHASES[5:]),
            ("verify", "verifier", ()),
        ):
            with self.subTest(phase=phase):
                self.configure(fail=phase)
                self.refused(message, forbidden)

    # WO-732@v2: neither an ad-hoc chain nor a signature without runtime may reach notarization.
    def test_signature_requirements(self):
        for key, message in (("authority", "Developer ID Application"), ("runtime", "runtime flag")):
            with self.subTest(proof=key):
                self.configure(**{key: False})
                self.refused(message, PHASES[1:])

    # WO-732@v2: successful submissions are not accepted unless their structured verdict says Accepted.
    def test_notary_must_accept(self):
        for status in ("Invalid", "In Progress", ""):
            with self.subTest(status=status):
                self.configure(status=status)
                self.refused("notarization was not Accepted", PHASES[2:])
        self.configure(malformed_notary=True)
        self.refused("metadata", PHASES[2:])

    # WO-732@v2: a quarantined run must report precisely the requested CLI version before upload.
    def test_quarantine_wrong_version(self):
        for version in ("pastewatch-cli 0.44.2", "0.45.0", "pastewatch-cli 0.45.0 extra", "pastewatch-cli 0.45.0\n"):
            with self.subTest(version=version):
                self.configure(version=version)
                self.refused("quarantine version mismatch", PHASES[3:])

    # WO-732@v2: without an override, the caller's working directory is used independently of HOME.
    def test_default_work_directory(self):
        self.env.pop("PASTEWATCH_SIGN_DIR")
        self.env["HOME"] = str(self.root / "fixture-home")
        self.assertEqual(self.invoke().returncode, 0)
        expected = str(self.cwd)
        self.assertTrue(all(event["cwd"] == expected for event in self.events() if event["phase"] in PHASES))

    # WO-732@v2: the explicitly supplied profile reaches the notarization command without substitution.
    def test_notary_profile(self):
        for profile in ("fixture-profile", "fixture-alternate-profile"):
            with self.subTest(profile=profile):
                self.configure()
                self.env["NOTARY_PROFILE"] = profile
                self.assertEqual(self.invoke().returncode, 0)
                args = next(event["args"] for event in self.events() if event["phase"] == "notarize")
                self.assertEqual(args[args.index("--keychain-profile") + 1], profile)

    # WO-732@v2: success must prove the full ordered pipeline and six fail-loud asset downloads.
    def test_success_order(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        events = self.events()
        self.assertEqual([event["phase"] for event in events if event["phase"] in PHASES], list(PHASES))
        self.assertEqual(sum(event["phase"] == "download" for event in events), 6)
        self.assertFalse(self.env["GH_TOKEN"] in result.stdout + result.stderr)
        self.assertTrue((Path(self.env["PASTEWATCH_SIGN_DIR"]) / "quarantine/pastewatch-cli").is_file())

    # WO-734@v1: operators see each phase in order while long downloads and notarization are running.
    def test_phase_progress_order(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        expected = ["START preflight"]
        for asset in ASSETS:
            expected.extend(("START download " + asset, "START download " + asset + ".sha256",
                             "START published checksum " + asset))
        expected.extend(("START sign", "START signature check", "START notarize (can take minutes)",
                         "START quarantine run", "START upload", "START publish cask", "START verify (attempt 1 of 5)"))
        phases = [line for line in result.stderr.splitlines() if line.startswith("START ")]
        self.assertEqual(phases, expected)

    # WO-734@v1: curl's own stderr remains visible while the downloaded bytes go to files.
    def test_download_progress_is_visible(self):
        self.configure(download_progress=True)
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr.count("fixture download progress\n"), 6)
        self.assertFalse("fixture download progress" in result.stdout)

    # WO-734@v1: progress and failures must not replay identities, profiles, authentication or private diagnostics.
    def test_progress_does_not_expose_sensitive_output(self):
        diagnostic = "".join(("fixture", "-private-diagnostic"))
        for phase in (None, "sign", "notarize", "upload"):
            with self.subTest(phase=phase):
                self.configure(fail=phase, private_diagnostic=diagnostic)
                result = self.invoke()
                self.assertEqual(result.returncode, 0 if phase is None else 1)
                output = result.stdout + result.stderr
                private = (self.env["APP_ID"], self.env["NOTARY_PROFILE"], self.env["GH_TOKEN"],
                           diagnostic, '"status": "Accepted"', "CodeDirectory flags=")
                self.assertTrue(all(value not in output for value in private), "private tool output escaped capture")

    # WO-734@v1: the verifier's public diagnostics reach both streams unchanged, not just a generic failure.
    def test_verifier_output_passes_through(self):
        public_stdout = "PASS fixture checksum\nVERIFIED fixture release\n"
        public_stderr = "PASS fixture stderr diagnostic\n"
        self.configure(verifier_stdout=public_stdout, verifier_stderr=public_stderr)
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout == public_stdout + "PASS signed macOS release v0.45.0\n")
        self.assertTrue(result.stderr.endswith(public_stderr))

    # WO-734@v1: propagation retries must not repeat signing, uploads or cask publication.
    def test_verifier_retries_then_passes(self):
        self.configure(verifier_failures=2)
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        events = self.events()
        retries = [event["phase"] for event in events if event["phase"] in ("verify", "sleep")]
        self.assertEqual(retries, ["verify", "sleep", "verify", "sleep", "verify"])
        self.assertEqual([event["args"] for event in events if event["phase"] == "sleep"], [["15"], ["30"]])
        self.assertEqual(sum(event["phase"] == "upload" for event in events), 1)
        self.assertEqual(sum(event["phase"] == "publish" for event in events), 1)
        self.assertTrue("PASS signed macOS release v0.45.0\n" in result.stdout)
        for attempt in (1, 2):
            self.assertTrue("FAIL fixture propagation attempt " + str(attempt) + "\n" in result.stderr)
        self.assertFalse("FAIL verifier" in result.stderr)

    # WO-734@v1: persistent propagation failures stop after five attempts with the full bounded backoff.
    def test_verifier_stops_after_five_failures(self):
        self.configure(verifier_failures=5)
        result = self.invoke()
        self.assertEqual(result.returncode, 1)
        events = self.events()
        self.assertEqual(sum(event["phase"] == "verify" for event in events), 5)
        waits = [event["args"] for event in events if event["phase"] == "sleep"]
        self.assertEqual(waits, [["15"], ["30"], ["60"], ["60"]])
        self.assertEqual(sum(event["phase"] == "upload" for event in events), 1)
        self.assertEqual(sum(event["phase"] == "publish" for event in events), 1)
        self.assertFalse("PASS signed macOS release" in result.stdout)
        self.assertTrue(result.stderr.endswith("FAIL verifier\n"))
        for attempt in range(1, 6):
            self.assertTrue("FAIL fixture propagation attempt " + str(attempt) + "\n" in result.stderr)

    # WO-732@v2: the read-only verifier must refuse unsupported hosts before any release or tap lookup.
    def test_verifier_refuses_non_macos(self):
        self.configure(host="Linux")
        env = dict(self.env)
        env["PATH"] = str(self.bin) + os.pathsep + env.get("PATH", "")
        result = subprocess.run(
            ["bash", str(SIGNER.parent / "verify-release.sh"), "0.45.0"], env=env,
            capture_output=True, text=True, timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("macOS is required", result.stderr)
        self.assertEqual([event["phase"] for event in self.events()], ["host"])


unittest.main(argv=[sys.argv[0]], verbosity=2)
PY
