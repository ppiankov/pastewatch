import Foundation
import XCTest

final class ReleaseWorkflowTests: XCTestCase {
    // WO-520@v2: automated tagging must produce one release event, not push plus dispatch.
    func testAutoTagUsesBuiltInTokenAndOneExplicitDispatch() throws {
        let workflow = try source(".github/workflows/ci.yml")

        XCTAssertTrue(workflow.contains("GH_TOKEN: ${{ github.token }}"))
        XCTAssertFalse(workflow.contains("GH_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}"))
        XCTAssertEqual(occurrences(of: "gh workflow run release.yml", in: workflow), 1)
        XCTAssertTrue(workflow.contains("if: steps.tag.outputs.pushed == 'true'"))
    }

    // WO-520@v2: both operator entry points remain, with duplicate attempts serialized by tag.
    func testReleaseTriggersAndConcurrencyAreTagScoped() throws {
        let workflow = try source(".github/workflows/release.yml")

        XCTAssertTrue(workflow.contains("push:\n    tags:"))
        XCTAssertTrue(workflow.contains("workflow_dispatch:"))
        XCTAssertTrue(workflow.contains("group: release-${{ github.event_name == 'workflow_dispatch' && inputs.tag || github.ref_name }}"))
        XCTAssertTrue(workflow.contains("cancel-in-progress: false"))
    }

    // WO-520@v2: one run publishes assets before deriving and writing formula checksums.
    // WO-731@v2: checksum and write assertions follow the logic extracted into the cask publisher.
    func testReleasePublishesAssetsBeforeCaskUpdate() throws {
        // WO-732@v2: only the local signing path may publish the cask after its asset upload.
        let workflow = try source(".github/workflows/release.yml")
        XCTAssertFalse(workflow.contains("Publish Homebrew cask"))
        XCTAssertFalse(workflow.contains("publish-homebrew-cask.sh"))
        XCTAssertFalse(workflow.contains("HOMEBREW_TAP_TOKEN"))
        let signer = try source("scripts/sign-macos-release.sh")
        let uploadIndex = try XCTUnwrap(signer.range(of: "\"release\", \"upload\"")?.lowerBound)
        let publishIndex = try XCTUnwrap(signer.range(of: "run_script(\"PUBLISHER\",")?.lowerBound)
        XCTAssertLessThan(uploadIndex, publishIndex)
    }

    // WO-733@v1: both release architectures must prove their runtime independence before publication.
    func testLinuxReleasesHaveStandaloneRuntimeChecks() throws {
        let workflow = try source(".github/workflows/release.yml")
        let command = "swift build -c release --product PastewatchCLI --static-swift-stdlib"
        XCTAssertEqual(occurrences(of: command, in: workflow), 2)
        XCTAssertEqual(occurrences(of: "container: debian:bookworm-slim", in: workflow), 2)
        XCTAssertEqual(occurrences(of: "apt-get install -y -qq libcurl4", in: workflow), 2)
        XCTAssertTrue(workflow.contains("  check-linux:\n"))
        XCTAssertTrue(workflow.contains("  check-linux-arm64:\n"))
        XCTAssertTrue(workflow.contains("actual=$(./release/pastewatch-cli-linux-amd64 version)"))
        XCTAssertTrue(workflow.contains("actual=$(./release/pastewatch-cli-linux-arm64 version)"))
        XCTAssertTrue(workflow.contains(
            "needs: [resolve, test, build-linux, build-linux-arm64, check-linux, check-linux-arm64]"
        ))
        XCTAssertEqual(occurrences(
            of: #"test "$actual" = "pastewatch-cli ${RELEASE_TAG#v}""#, in: workflow
        ), 2)
    }

    // WO-733@v1: PR and tagging gates must observe a standalone CLI outside the Swift toolchain.
    func testLinuxCIHasStandaloneRuntimeCheck() throws {
        let workflow = try source(".github/workflows/ci.yml")
        XCTAssertTrue(workflow.contains("swift build -c release --product PastewatchCLI --static-swift-stdlib"))
        XCTAssertTrue(workflow.contains("container: debian:bookworm-slim"))
        XCTAssertTrue(workflow.contains("apt-get install -y -qq libcurl4"))
        XCTAssertTrue(workflow.contains("actual=$(./release/PastewatchCLI version)"))
        XCTAssertTrue(workflow.contains(#"test "$actual" = "pastewatch-cli $CLI_VERSION""#))
        XCTAssertTrue(workflow.contains("CLI_VERSION: ${{ needs.build-linux.outputs.version }}"))
        XCTAssertTrue(workflow.contains("needs: [build, build-linux, check-linux, lint, audit-extension]"))
    }

    // WO-733@v1: bare Linux runners need libcurl's development library before linking FoundationNetworking.
    func testNonContainerLinuxBuildsInstallCurlBeforeStaticLinking() throws {
        let workflows = [
            (".github/workflows/ci.yml", "check-linux"),
            (".github/workflows/release.yml", "build-linux-arm64")
        ]
        for (path, nextJob) in workflows {
            let workflow = try source(path)
            let jobStart = try XCTUnwrap(workflow.range(of: "\n  build-linux:\n")?.upperBound)
            let jobEnd = try XCTUnwrap(workflow.range(of: "\n  \(nextJob):\n")?.lowerBound)
            let job = workflow[jobStart..<jobEnd]
            let installIndex = try XCTUnwrap(job.range(
                of: "sudo apt-get update && sudo apt-get install -y libcurl4-openssl-dev"
            )?.lowerBound, path)
            let buildIndex = try XCTUnwrap(job.range(of: "--static-swift-stdlib")?.lowerBound, path)
            XCTAssertLessThan(installIndex, buildIndex, path)
        }
    }

    // WO-737@v1: the app and standalone GUI must share universal bytes and pass the publication gate.
    func testMacOSGUIUsesUniversalBinaryAndArchitectureGate() throws {
        let workflow = try source(".github/workflows/release.yml")
        XCTAssertTrue(workflow.contains(
            "lipo -create .build/arm64-apple-macosx/release/Pastewatch " +
            ".build/x86_64-apple-macosx/release/Pastewatch -output release/pastewatch"
        ))
        XCTAssertTrue(workflow.contains("codesign -s - -f release/pastewatch\n"))
        XCTAssertTrue(workflow.contains(
            #"cp release/pastewatch "release/Pastewatch.app/Contents/MacOS/Pastewatch""#
        ))
        let ambiguousGUIPath = try NSRegularExpression(pattern: #"\.build/release/Pastewatch(?:[\s"']|$)"#)
        let fullRange = NSRange(workflow.startIndex..<workflow.endIndex, in: workflow)
        XCTAssertEqual(ambiguousGUIPath.numberOfMatches(in: workflow, range: fullRange), 0)
        let header = try XCTUnwrap(workflow.range(of: "- name: Check macOS binary architectures"))
        let nextStep = try XCTUnwrap(workflow.range(
            of: "\n      - name:", range: header.upperBound..<workflow.endIndex
        ))
        let check = String(workflow[header.lowerBound..<nextStep.lowerBound])
        for path in ["release/pastewatch-cli", "release/pastewatch", "release/Pastewatch.app/Contents/MacOS/Pastewatch"] {
            XCTAssertTrue(check.contains(path))
        }
        XCTAssertTrue(check.contains(#"lipo -archs "$binary""#))
        XCTAssertTrue(check.contains(#""arm64 x86_64"|"x86_64 arm64""#))
        XCTAssertTrue(check.contains("exit 1"))
        let bundleCopy = try XCTUnwrap(workflow.range(of: "cp release/pastewatch")?.lowerBound)
        let publication = try XCTUnwrap(workflow.range(of: "- name: Create Release")?.lowerBound)
        XCTAssertLessThan(bundleCopy, header.lowerBound)
        XCTAssertLessThan(header.lowerBound, publication)
    }

    // WO-528@v2: one source version must agree with every release-facing metadata surface.
    func testReleaseMetadataMatchesSourceVersion() throws {
        let versionSource = try source("Sources/PastewatchCore/Version.swift")
        let regex = try NSRegularExpression(pattern: #"current\s*=\s*"([^"]+)""#)
        let sourceRange = NSRange(versionSource.startIndex..<versionSource.endIndex, in: versionSource)
        let match = try XCTUnwrap(regex.firstMatch(in: versionSource, range: sourceRange))
        let versionRange = try XCTUnwrap(Range(match.range(at: 1), in: versionSource))
        let version = String(versionSource[versionRange])

        let readme = try source("README.md")
        XCTAssertTrue(readme.contains("version-\(version)-blue"))
        XCTAssertTrue(readme.contains("**v\(version)**"))
        XCTAssertTrue(try source("docs/agent-safety.md").contains("rev: v\(version)"))
        XCTAssertTrue(try source("docs/status.md").contains("v\(version)"))
        XCTAssertTrue(try source("CHANGELOG.md").contains("## [\(version)] -"))
    }

    // WO-520@v2: source-contract tests read workflow files from the package root.
    private func source(_ relativePath: String) throws -> String {
        let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        return try String(contentsOf: root.appendingPathComponent(relativePath), encoding: .utf8)
    }

    // WO-520@v2: dispatch count is an exact contract, not a loose contains check.
    private func occurrences(of needle: String, in value: String) -> Int {
        value.components(separatedBy: needle).count - 1
    }
}
