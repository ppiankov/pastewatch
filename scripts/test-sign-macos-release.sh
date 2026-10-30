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
import zipfile

SIGNER = Path(sys.argv[1]) / "scripts/sign-macos-release.sh"
ASSETS = ("pastewatch-cli", "pastewatch-cli-linux-amd64", "pastewatch-cli-linux-arm64")
# WO-735@v1: app archives and the bare GUI executable share the release's existing names.
APP_ASSETS = ("Pastewatch-v0.45.0.zip", "Pastewatch-v0.45.0.dmg", "pastewatch")
ALL_ASSETS = ASSETS + APP_ASSETS
# WO-735@v1: each new proof has a visible phase without printing tool diagnostics.
APP_PROGRESS = (
    "app extraction", "app executable sign", "app bundle sign", "app signature check",
    "app notarize (can take minutes)", "app staple", "app ZIP", "app DMG",
    "DMG sign", "DMG signature check", "DMG notarize (can take minutes)", "DMG staple",
    "GUI sign", "GUI signature check", "GUI notarize (can take minutes)",
    "app Gatekeeper check", "DMG Gatekeeper check",
)
PHASES = ("sign", "notarize", "quarantine_run", "upload", "publish", "verify")
FAKE = r'''#!/usr/bin/env python3
# WO-732@v2: fixture tools never delegate to real signing, notarization, upload or publishing commands.
import hashlib
import json
import os
from pathlib import Path
import sys
import zipfile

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
    # WO-735@v1: app assessment and image-tool diagnostics are private too.
    if role in ("codesign", "xcrun", "gh", "spctl", "hdiutil") and config.get("private_diagnostic"):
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
    # WO-735@v1: the same fake serves signer downloads and read-only verifier downloads.
    output_flag = "--output" if "--output" in args else "-o"
    if not any(flag in args for flag in ("-fL", "-fsSL")) or output_flag not in args:
        sys.exit(91)
    output = Path(args[args.index(output_flag) + 1])
    name = output.name
    if args[-1] != "https://github.com/ppiankov/pastewatch/releases/download/v0.45.0/" + name:
        sys.exit(92)
    source = Path(os.environ["SIGN_FIXTURE_ARTIFACTS"]) / name
    content = source.read_bytes()
    if config.get("bad_checksum") == name:
        content += b"changed"
    output.write_bytes(content)
    # WO-734@v1: download progress must escape capture without exposing signing-tool output.
    if config.get("download_progress"):
        print("fixture download progress", file=sys.stderr)
elif role == "codesign":
    # WO-735@v1: target-specific events prove inside-out signing without invoking any system signer.
    target = Path(args[-1])
    if target.suffix == ".app":
        prefix = "app_"
    elif target.parent.name == "MacOS":
        prefix = "app_inner_"
    elif target.suffix == ".dmg":
        prefix = "dmg_"
    elif target.name == "pastewatch":
        prefix = "gui_"
    else:
        prefix = ""
    if "--force" in args:
        phase = prefix + "sign"
        record(phase)
        if "--timestamp" not in args or "--deep" in args or "--entitlements" in args:
            sys.exit(93)
        if args[args.index("--sign") + 1] != os.environ["APP_ID"]:
            sys.exit(93)
        if prefix != "dmg_" and args[args.index("--options") + 1] != "runtime":
            sys.exit(93)
        if target.suffix == ".app":
            if not (target / "Contents/MacOS/Pastewatch").read_bytes().endswith(b"\nsigned\n"):
                sys.exit(93)
            signature = target / "Contents/_CodeSignature/CodeResources"
            signature.parent.mkdir(exist_ok=True)
            signature.write_bytes(b"fixture signature")
        else:
            target.write_bytes(target.read_bytes() + b"\nsigned\n")
    elif "--verify" in args:
        record(prefix + "signature_verify")
        if "--strict" not in args or (target.suffix == ".app" and "--deep" not in args):
            sys.exit(94)
    elif "-dvvv" in args:
        phase = prefix + "signature_details"
        record(phase)
        if config.get("authorities", {}).get(phase, config.get("authority", True)):
            print("Authority=Developer ID Application: Signing Fixture", file=sys.stderr)
        runtime = config.get("runtimes", {}).get(phase, config.get("runtime", True))
        print("CodeDirectory flags=" + ("0x10000(runtime)" if runtime else "0x0(none)"), file=sys.stderr)
    else:
        sys.exit(95)
elif role == "xcrun":
    if args == ["--find", "notarytool"]:
        record("notary_lookup")
        print("/fixture/notarytool")
    # WO-735@v1: only bundles and disk images support stapling; bare executables never do.
    elif args[:1] == ["stapler"]:
        target = Path(args[-1])
        prefix = "app_" if target.suffix == ".app" else "dmg_"
        phase = prefix + ("staple" if args[1] == "staple" else "staple_validate")
        record(phase)
        if target.suffix not in (".app", ".dmg"):
            sys.exit(96)
        if args[1] == "staple":
            if target.is_dir():
                (target / "Contents/fixture-ticket").write_bytes(b"fixture ticket")
            else:
                target.write_bytes(target.read_bytes() + b"\nstapled\n")
        elif not (target / "Contents/fixture-ticket").is_file():
            sys.exit(96)
    else:
        target = Path(args[2])
        prefix = {"Pastewatch-notary.zip": "app_", "pastewatch.zip": "gui_"}.get(target.name, "")
        if target.suffix == ".dmg":
            prefix = "dmg_"
        phase = prefix + "notarize"
        record(phase)
        if args[:2] != ["notarytool", "submit"] or "--wait" not in args:
            sys.exit(96)
        if args[args.index("--output-format") + 1] != "json" or not Path(args[2]).is_file():
            sys.exit(97)
        if config.get("malformed_notary") or phase in config.get("malformed_notaries", []):
            print("not JSON")
        else:
            status = config.get("notary_statuses", {}).get(phase, config.get("status", "Accepted"))
            print(json.dumps({"status": status}))
elif role == "ditto":
    # WO-735@v1: real fixture ZIPs prove that the rebuilt archive includes the stapled bundle.
    if args[:2] == ["-x", "-k"]:
        record("app_extract")
        with zipfile.ZipFile(args[2]) as archive:
            archive.extractall(args[3])
    else:
        if args[:3] != ["-c", "-k", "--keepParent"]:
            sys.exit(98)
        target, output = Path(args[-2]), Path(args[-1])
        phase = {"Pastewatch-notary.zip": "app_archive", "pastewatch.zip": "gui_archive"}.get(output.name, "archive")
        if output.name.startswith("Pastewatch-v"):
            phase = "app_zip"
        record(phase)
        with zipfile.ZipFile(output, "w") as archive:
            files = target.rglob("*") if target.is_dir() else (target,)
            for path in files:
                if path.is_file():
                    archive.write(path, str(path.relative_to(target.parent)))
elif role == "hdiutil":
    # WO-735@v1: the fake enforces the release workflow's image layout and compression arguments.
    record("dmg_create")
    app = Path(args[args.index("-srcfolder") + 1])
    expected = ["create", "-volname", "Pastewatch", "-srcfolder", str(app), "-ov", "-format", "UDZO", args[-1]]
    if args != expected or app.name != "Pastewatch.app" or not (app / "Contents/fixture-ticket").is_file():
        sys.exit(98)
    Path(args[-1]).write_bytes(b"fixture DMG with stapled app")
elif role == "spctl":
    # WO-735@v1: a zero exit code alone does not prove the app has a notarized Developer ID verdict.
    target = Path(args[-1])
    prefix = "app_" if target.suffix == ".app" else "dmg_"
    record(prefix + "spctl")
    expected = ["-a", "-vv", "-t", "exec", str(target)] if prefix == "app_" else [
        "-a", "-vv", "-t", "open", "--context", "context:primary-signature", str(target)
    ]
    if args != expected:
        sys.exit(98)
    print("source=" + config.get("spctl_source", "Notarized Developer ID"), file=sys.stderr)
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
    # WO-735@v1: all replaced macOS artifacts get fresh checksums, including both app containers.
    if args[:2] != ["-a", "256"]:
        sys.exit(102)
    target = Path(args[-1])
    print(hashlib.sha256(target.read_bytes()).hexdigest() + "  " + args[-1])
elif role == "gh":
    # WO-735@v1: read-only verifier fixtures emulate public GETs without any network or tap write.
    if config.get("verify_mode"):
        record("verify_api")
        if args[:2] == ["run", "list"]:
            print("123")
        elif args[:2] == ["run", "view"]:
            print("completed\tsuccess")
        elif "git/ref/tags" in args[1]:
            print("commit\t" + "a" * 40)
        elif "GET" in args:
            print(config["cask"])
        else:
            sys.exit(103)
    elif args == ["auth", "token"]:
        record("auth")
        print(config.get("auth_token", ""))
    else:
        record("upload")
        # WO-735@v1: one upload contains the CLI and every replaced GUI asset with its checksum.
        names = ("pastewatch-cli", "Pastewatch-v0.45.0.zip", "Pastewatch-v0.45.0.dmg", "pastewatch")
        files = [item for name in names for item in (name, name + ".sha256")]
        if args != ["release", "upload", "v0.45.0", *files, "--clobber", "-R", "ppiankov/pastewatch"]:
            sys.exit(103)
        for name in names:
            expected = hashlib.sha256(Path(name).read_bytes()).hexdigest() + "  " + name + "\n"
            if Path(name + ".sha256").read_text() != expected:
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
elif role == "lipo":
    # WO-737@v1: verifier architecture proofs use controlled slices, never the host tool on fixture bytes.
    record("architectures")
    if len(args) != 2 or args[0] != "-archs" or not Path(args[1]).is_file():
        sys.exit(109)
    print(config.get("architectures", {}).get(Path(args[1]).name, "x86_64 arm64"))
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
        # WO-735@v1: the input ZIP preserves a real bundle layout with synthetic executable and resource bytes.
        for index, name in enumerate(ALL_ASSETS):
            content = f"synthetic artifact {index}\n".encode()
            (self.artifacts / name).write_bytes(content)
        self.app_members = {
            "Pastewatch.app/Contents/MacOS/Pastewatch": b"fixture app executable",
            "Pastewatch.app/Contents/Resources/AppIcon.icns": b"fixture icon",
            "Pastewatch.app/Contents/Info.plist": b"fixture app metadata",
        }
        with zipfile.ZipFile(self.artifacts / APP_ASSETS[0], "w") as archive:
            for name, content in self.app_members.items():
                archive.writestr(name, content)
        for name in ALL_ASSETS:
            content = (self.artifacts / name).read_bytes()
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
        # WO-735@v1: image creation and Gatekeeper assessments never reach real system tools in tests.
        # WO-737@v1: the verifier's new architecture inspection stays inside the fake PATH.
        for name in ("uname", "curl", "codesign", "xcrun", "ditto", "gh", "shasum", "xattr", "sleep", "hdiutil", "spctl", "lipo",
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

    # WO-735@v1: exercise the real verifier with public release fixtures and fake OS/network commands.
    def invoke_release_verifier(self, **options):
        (self.artifacts / "pastewatch-cli").write_bytes(b"#!/bin/sh\nprintf '%s\\n' '0.45.0'\n")
        with zipfile.ZipFile(self.artifacts / APP_ASSETS[0], "a") as archive:
            if "Pastewatch.app/Contents/fixture-ticket" not in archive.namelist():
                archive.writestr("Pastewatch.app/Contents/fixture-ticket", b"fixture ticket")
        for name in ALL_ASSETS:
            digest = hashlib.sha256((self.artifacts / name).read_bytes()).hexdigest()
            (self.artifacts / (name + ".sha256")).write_text(digest + "  " + name + "\n")
        lines = ['cask "pastewatch" do', '  version "0.45.0"', "  on_macos do"]
        for index, name in enumerate(ASSETS):
            if index:
                if index == 1:
                    lines.extend(("  on_linux do", "    on_intel do"))
                else:
                    lines.append("    on_arm do")
            digest = hashlib.sha256((self.artifacts / name).read_bytes()).hexdigest()
            lines.extend((f'    sha256 "{digest}"',
                          f'    url "https://github.com/ppiankov/pastewatch/releases/download/v#{{version}}/{name}"',
                          "  end"))
        lines.extend(("  end", "end"))
        self.configure(verify_mode=True, cask="\n".join(lines), **options)
        env = dict(self.env)
        env["PATH"] = str(self.bin) + os.pathsep + env.get("PATH", "")
        return subprocess.run(
            ["bash", str(SIGNER.parent / "verify-release.sh"), "0.45.0"], env=env,
            capture_output=True, text=True, timeout=20, cwd=self.cwd,
        )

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
    # WO-735@v1: app assets have the same pre-signing checksum requirement as the existing binaries.
    def test_checksum_mismatch(self):
        for name in ALL_ASSETS:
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
        # WO-735@v1: the three additional app assets and their checksums must all be downloaded.
        self.assertEqual(sum(event["phase"] == "download" for event in events), 2 * len(ALL_ASSETS))
        self.assertFalse(self.env["GH_TOKEN"] in result.stdout + result.stderr)
        self.assertTrue((Path(self.env["PASTEWATCH_SIGN_DIR"]) / "quarantine/pastewatch-cli").is_file())

    # WO-734@v1: operators see each phase in order while long downloads and notarization are running.
    def test_phase_progress_order(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        expected = ["START preflight"]
        # WO-735@v1: downloads and new app proofs remain visible before the single upload.
        for asset in ALL_ASSETS:
            expected.extend(("START download " + asset, "START download " + asset + ".sha256",
                             "START published checksum " + asset))
        expected.extend(("START sign", "START signature check", "START notarize (can take minutes)",
                         "START quarantine run"))
        expected.extend("START " + phase for phase in APP_PROGRESS)
        expected.extend(("START release checksums", "START upload", "START publish cask", "START verify (attempt 1 of 5)"))
        phases = [line for line in result.stderr.splitlines() if line.startswith("START ")]
        self.assertEqual(phases, expected)

    # WO-734@v1: curl's own stderr remains visible while the downloaded bytes go to files.
    def test_download_progress_is_visible(self):
        self.configure(download_progress=True)
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        # WO-735@v1: curl progress covers app assets as well as the original CLI assets.
        self.assertEqual(result.stderr.count("fixture download progress\n"), 2 * len(ALL_ASSETS))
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

    # WO-735@v1: bundle signing, stapling, packaging and assessments must all finish before one upload.
    def test_app_release_order_and_payloads(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0)
        events = self.events()
        order = (
            "app_extract", "app_inner_sign", "app_sign", "app_signature_verify", "app_signature_details",
            "app_archive", "app_notarize", "app_staple", "app_zip", "dmg_create", "dmg_sign",
            "dmg_signature_verify", "dmg_signature_details", "dmg_notarize", "dmg_staple",
            "gui_sign", "gui_signature_verify", "gui_signature_details", "gui_archive", "gui_notarize",
            "app_spctl", "dmg_spctl", "upload", "publish", "verify",
        )
        self.assertEqual([event["phase"] for event in events if event["phase"] in order], list(order))
        downloads = [index for index, event in enumerate(events) if event["phase"] == "download"]
        self.assertEqual(len(downloads), 2 * len(ALL_ASSETS))
        self.assertLess(max(downloads), next(index for index, event in enumerate(events) if event["phase"] == "sign"))
        work = Path(self.env["PASTEWATCH_SIGN_DIR"])
        with zipfile.ZipFile(work / APP_ASSETS[0]) as archive:
            for name, content in self.app_members.items():
                if "/MacOS/" in name:
                    content += b"\nsigned\n"
                self.assertTrue(archive.read(name) == content)
            self.assertTrue(archive.read("Pastewatch.app/Contents/fixture-ticket") == b"fixture ticket")
        self.assertTrue((work / APP_ASSETS[1]).read_bytes().endswith(b"\nsigned\n\nstapled\n"))
        self.assertTrue((work / "pastewatch").read_bytes().endswith(b"\nsigned\n"))
        for name in ("pastewatch-cli", *APP_ASSETS):
            digest = hashlib.sha256((work / name).read_bytes()).hexdigest()
            self.assertTrue((work / (name + ".sha256")).read_text() == digest + "  " + name + "\n")
        for name in ASSETS[1:]:
            self.assertTrue((work / name).read_bytes() == (self.artifacts / name).read_bytes())

    # WO-735@v1: every new external failure is fail-closed before upload or cask publication.
    def test_app_tool_failures_stop_before_upload(self):
        failures = (
            ("app_extract", "app extraction"), ("app_inner_sign", "app executable sign"),
            ("app_sign", "app bundle sign"), ("app_signature_verify", "app signature verification"),
            ("app_signature_details", "app signature details"), ("app_archive", "app notarization archive"),
            ("app_staple", "app staple"), ("app_zip", "app ZIP"), ("dmg_create", "app DMG"),
            ("dmg_sign", "DMG sign"), ("dmg_signature_verify", "DMG signature verification"),
            ("dmg_signature_details", "DMG signature details"), ("dmg_staple", "DMG staple"),
            ("gui_sign", "GUI sign"), ("gui_signature_verify", "GUI signature verification"),
            ("gui_signature_details", "GUI signature details"), ("gui_archive", "GUI notarization archive"),
            ("app_spctl", "app Gatekeeper check"), ("dmg_spctl", "DMG Gatekeeper check"),
        )
        for phase, message in failures:
            with self.subTest(phase=phase):
                self.configure(fail=phase)
                self.refused(message, ("upload", "publish", "verify"))

    # WO-735@v1: all app-related notarizations require an Accepted verdict, not just a successful command.
    def test_app_notary_verdicts_are_required(self):
        for phase, label in (("app_notarize", "app"), ("dmg_notarize", "DMG"), ("gui_notarize", "GUI")):
            for status in ("Invalid", "In Progress"):
                with self.subTest(phase=phase, status=status):
                    self.configure(notary_statuses={phase: status})
                    self.refused(label + " notarization was not Accepted", ("upload", "publish", "verify"))
            with self.subTest(phase=phase, status="malformed"):
                self.configure(malformed_notaries=[phase])
                self.refused("metadata", ("upload", "publish", "verify"))

    # WO-735@v1: Developer ID and runtime requirements apply to the GUI as well as the CLI.
    def test_app_signature_requirements(self):
        for phase in ("app_signature_details", "dmg_signature_details", "gui_signature_details"):
            with self.subTest(phase=phase):
                self.configure(authorities={phase: False})
                self.refused("Developer ID Application", ("upload", "publish", "verify"))
        for phase in ("app_signature_details", "gui_signature_details"):
            with self.subTest(phase=phase):
                self.configure(runtimes={phase: False})
                self.refused("runtime flag", ("upload", "publish", "verify"))

    # WO-735@v1: acceptance must explicitly name notarized Developer ID even when spctl exits zero.
    def test_app_spctl_requires_notarized_source(self):
        self.configure(spctl_source="Unnotarized Developer ID")
        self.refused("app Gatekeeper notarized Developer ID", ("upload", "publish", "verify"))

    # WO-735@v1: app signing never silently falls back to a real image or Gatekeeper command.
    def test_app_tools_are_required_in_preflight(self):
        for name in ("HDIUTIL", "SPCTL"):
            with self.subTest(tool=name):
                self.env["PASTEWATCH_SIGN_" + name] = str(self.root / "missing")
                self.refused("required tool unavailable: " + name.lower(), PHASES)
                self.env["PASTEWATCH_SIGN_" + name] = str(self.bin / name.lower())

    # WO-735@v1: every app-tool failure keeps private diagnostics captured, including assessment failures.
    def test_app_private_diagnostics_stay_captured(self):
        diagnostic = "".join(("fixture", "-app-private-diagnostic"))
        for phase in (None, "app_notarize", "app_staple", "dmg_create", "dmg_spctl"):
            with self.subTest(phase=phase):
                self.configure(fail=phase, private_diagnostic=diagnostic)
                result = self.invoke()
                self.assertEqual(result.returncode, 0 if phase is None else 1)
                private = (self.env["APP_ID"], self.env["NOTARY_PROFILE"], self.env["GH_TOKEN"],
                           diagnostic, '"status": "Accepted"', "source=Notarized Developer ID")
                self.assertTrue(all(value not in result.stdout + result.stderr for value in private))

    # WO-735@v1: the published ZIP is checked independently of the signing pipeline's own assertions.
    def test_release_verifier_accepts_signed_stapled_app(self):
        result = self.invoke_release_verifier()
        self.assertEqual(result.returncode, 0)
        self.assertTrue("PASS macOS app Developer ID Application, runtime and stapled notarization\n" in result.stdout)
        self.assertTrue(result.stdout.endswith("VERIFIED v0.45.0\n"))

    # WO-735@v1: neither an app ZIP nor a disk image can bypass the published-checksum proof.
    def test_release_verifier_checks_app_checksums(self):
        for name in APP_ASSETS[:2]:
            with self.subTest(asset=name):
                result = self.invoke_release_verifier(bad_checksum=name)
                self.assertEqual(result.returncode, 1)
                self.assertTrue("FAIL published checksum " + name in result.stderr)

    # WO-735@v1: ad-hoc signatures, missing runtime, invalid signatures and missing tickets all refuse.
    def test_release_verifier_rejects_unprotected_app(self):
        for options, message in (
            ({"authorities": {"app_signature_details": False}}, "macOS app Developer ID Application authority"),
            ({"runtimes": {"app_signature_details": False}}, "macOS app hardened runtime"),
            ({"fail": "app_signature_verify"}, "macOS app signature verification"),
            ({"fail": "app_staple_validate"}, "macOS app stapled notarization"),
        ):
            with self.subTest(proof=message):
                result = self.invoke_release_verifier(**options)
                self.assertEqual(result.returncode, 1)
                self.assertTrue("FAIL " + message in result.stderr)

    # WO-737@v1: universal binaries may list the two slices in either order, but must include exactly both.
    def test_release_verifier_accepts_both_architecture_orders(self):
        for architectures in ("arm64 x86_64", "x86_64 arm64"):
            with self.subTest(architectures=architectures):
                slices = {name: architectures for name in ("pastewatch-cli", "pastewatch", "Pastewatch")}
                result = self.invoke_release_verifier(architectures=slices)
                self.assertEqual(result.returncode, 0)
                self.assertTrue(result.stdout.endswith("VERIFIED v0.45.0\n"))
                self.assertEqual(result.stdout.count("PASS macOS architectures "), 3)

    # WO-737@v1: each published executable independently refuses missing, duplicate or unexpected slices.
    def test_release_verifier_requires_both_architectures(self):
        targets = {
            "pastewatch-cli": "pastewatch-cli",
            "pastewatch": "pastewatch",
            "Pastewatch": "Pastewatch.app/Contents/MacOS/Pastewatch",
        }
        for target, label in targets.items():
            for architectures in ("arm64", "x86_64", "arm64 x86_64 arm64e", "arm64 arm64", ""):
                with self.subTest(target=target, architectures=architectures):
                    result = self.invoke_release_verifier(architectures={target: architectures})
                    self.assertEqual(result.returncode, 1)
                    self.assertTrue("FAIL macOS architectures " + label + "\n" in result.stderr)
                    self.assertFalse("VERIFIED" in result.stdout)

    # WO-737@v1: one verification run reports both GUI architecture defects instead of hiding the second one.
    def test_release_verifier_reports_both_gui_architecture_failures(self):
        result = self.invoke_release_verifier(architectures={"pastewatch": "arm64", "Pastewatch": "x86_64"})
        self.assertEqual(result.returncode, 1)
        self.assertTrue("PASS macOS architectures pastewatch-cli\n" in result.stdout)
        self.assertTrue("FAIL macOS architectures pastewatch\n" in result.stderr)
        self.assertTrue("FAIL macOS architectures Pastewatch.app/Contents/MacOS/Pastewatch\n" in result.stderr)
        self.assertTrue(result.stderr.endswith("FAIL macOS architecture checks\n"))

    # WO-737@v1: a failed architecture probe can never be mistaken for a verified release.
    def test_release_verifier_refuses_failed_lipo(self):
        result = self.invoke_release_verifier(fail="architectures")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr.count("FAIL macOS architectures "), 3)
        self.assertFalse("VERIFIED" in result.stdout)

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
