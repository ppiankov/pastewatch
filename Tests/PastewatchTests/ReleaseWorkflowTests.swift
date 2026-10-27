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
