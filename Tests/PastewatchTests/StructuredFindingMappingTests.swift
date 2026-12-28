import XCTest
@testable import PastewatchCore

final class StructuredFindingMappingTests: XCTestCase {
    // WO-686@v1: one unmappable member cannot discard the other files' scan evidence.
    func testDirectoryContinuesAfterUnmappableJSON() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            do {
                let report = try DirectoryScanner.scanWithStatistics(directory: fixture.directory.path, config: .defaultConfig)
                XCTAssertEqual(report.statistics.filesScanned, 3)
                XCTAssertEqual(report.files.count, 1)
                XCTAssertEqual(report.files.first?.filePath, "d-healthy.txt")
                XCTAssertEqual(report.files.first?.matches.count, 1)
            } catch {
                XCTFail("A mapping failure aborted the directory scan")
            }
        }
    }

    // WO-686@v1: unsafe mutation mapping keeps its refusal while diagnostics expose only a source location.
    func testMappingErrorReportsTypeSeverityAndJSONValueByteOffset() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            XCTAssertThrowsError(try DirectoryScanner.scanFileContentOrThrow(
                content: fixture.content, ext: "json", relativePath: "a-unmappable.json", config: .defaultConfig
            )) { error in
                XCTAssertTrue(error is StructuredMatchRangeError)
                XCTAssertTrue(error.localizedDescription.contains(fixture.type))
                XCTAssertTrue(error.localizedDescription.contains("severity=" + fixture.severity))
                XCTAssertTrue(error.localizedDescription.contains("byte_offset=\(fixture.byteOffset)"))
                XCTAssertFalse(error.localizedDescription.contains(fixture.secret))
            }
        }
    }

    // WO-686@v1: MCP directory results retain healthy findings and separately identify incomplete members.
    func testMCPDirectoryReportsPartialResultsWithoutSecretValues() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            let result = try mcp("pastewatch_scan_dir", path: fixture.directory.path, root: root)
            XCTAssertEqual(result["isError"] as? Bool, true)
            let blocks = try XCTUnwrap(result["content"] as? [[String: Any]])
            guard blocks.count == 3 else { return XCTFail("Missing separate unscannable-file diagnostics") }
            let summary = try XCTUnwrap(blocks[0]["text"] as? String)
            XCTAssertTrue(summary.contains("Scanned 3 files"))
            XCTAssertTrue(summary.contains("unscannable"))
            let findings = try decode(try XCTUnwrap(blocks[1]["text"] as? String)) as? [[String: Any]]
            XCTAssertEqual(findings?.count, 1)
            XCTAssertEqual(findings?.first?["file"] as? String, "d-healthy.txt")
            let failures = try XCTUnwrap(try decode(try XCTUnwrap(blocks[2]["text"] as? String)) as? [String: Any])
            let files = try XCTUnwrap(failures["unscannable_files"] as? [[String: Any]])
            XCTAssertEqual(files.count, 1)
            assertFailure(try XCTUnwrap(files.first), fixture: fixture)
            XCTAssertFalse(blocks.contains { ($0["text"] as? String)?.contains(fixture.secret) == true })
        }
    }

    // WO-686@v1: a single-file MCP mapping failure carries metadata, never its decoded secret value.
    func testMCPSingleFileReportsSafeLocationMetadata() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            let result = try mcp("pastewatch_scan_file", path: fixture.path.path, root: root)
            XCTAssertEqual(result["isError"] as? Bool, true)
            let blocks = try XCTUnwrap(result["content"] as? [[String: Any]])
            guard blocks.count == 2 else { return XCTFail("Missing structured finding metadata") }
            let payload = try XCTUnwrap(try decode(try XCTUnwrap(blocks[1]["text"] as? String)) as? [String: Any])
            assertFailure(payload, fixture: fixture)
            XCTAssertFalse(blocks.contains { ($0["text"] as? String)?.contains(fixture.secret) == true })
        }
    }

    // WO-686@v1: mapped JSON findings also expose byte locations without adding a value to MCP diagnostics.
    func testMappedSingleLineJSONReportsByteOffset() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            let prefix = jsonPrefix()
            try Data((prefix + "\"" + fixture.secret + "\"}").utf8).write(to: fixture.path)
            let result = try mcp("pastewatch_scan_file", path: fixture.path.path, root: root)
            XCTAssertNil(result["isError"])
            let blocks = try XCTUnwrap(result["content"] as? [[String: Any]])
            let findings = try XCTUnwrap(try decode(try XCTUnwrap(blocks[1]["text"] as? String)) as? [[String: Any]])
            XCTAssertEqual(findings.count, 1)
            XCTAssertEqual(findings.first?["byte_offset"] as? Int, prefix.utf8.count + 1)
            XCTAssertEqual(findings.first?["severity"] as? String, fixture.severity)
            XCTAssertNil(findings.first?["value"])
            XCTAssertFalse(blocks.contains { ($0["text"] as? String)?.contains(fixture.secret) == true })
        }
    }

    // WO-686@v1: CLI check output keeps the findings array and lists every failed member on stderr.
    func testCLIDirectoryRetainsJSONResultsAndListsEveryUnscannableFile() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            try Data(fixture.content.utf8).write(to: fixture.directory.appendingPathComponent("b-unmappable.json"))
            let result = try command(["scan", "--dir", fixture.directory.path, "--check", "--format", "json"], root: root)
            XCTAssertEqual(result.status, ScanExitContract.operationalFailure)
            guard !result.output.isEmpty else { return XCTFail("The scan discarded healthy-file results") }
            let rows = try XCTUnwrap(JSONSerialization.jsonObject(with: result.output) as? [[String: Any]])
            XCTAssertEqual(rows.count, 1)
            XCTAssertEqual(rows.first?["file"] as? String, "d-healthy.txt")
            let diagnostics = String(data: result.errors, encoding: .utf8) ?? ""
            let paths = diagnostics.components(separatedBy: "\n").filter { $0.hasPrefix("UNSCANNABLE:") }
            XCTAssertEqual(paths.count, 2)
            XCTAssertTrue(paths.contains { $0.contains("a-unmappable.json") })
            XCTAssertTrue(paths.contains { $0.contains("b-unmappable.json") })
            XCTAssertTrue(diagnostics.contains("byte_offset=\(fixture.byteOffset)"))
            XCTAssertFalse(diagnostics.contains(fixture.secret))
        }
    }

    // WO-686@v1: zero reportable findings does not make an incomplete directory clean in either format.
    func testIncompleteFindingFreeDirectoryStillFailsCheck() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root, healthyFinding: false)
            for format in ["text", "json"] {
                let result = try command(["scan", "--dir", fixture.directory.path, "--check", "--format", format], root: root)
                XCTAssertEqual(result.status, ScanExitContract.operationalFailure)
                let diagnostics = String(data: result.errors, encoding: .utf8) ?? ""
                XCTAssertTrue(diagnostics.contains("Scanned 2 files"))
                XCTAssertTrue(diagnostics.contains("unscannable"))
                XCTAssertTrue(diagnostics.contains("UNSCANNABLE:"))
                XCTAssertFalse(diagnostics.contains(fixture.secret))
            }
        }
    }

    // WO-686@v1: CLI single-file JSON errors report only safe diagnostic fields.
    func testCLISingleFileJSONReportsFailureWithoutValue() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            let result = try command(["scan", "--file", fixture.path.path, "--check", "--format", "json"], root: root)
            XCTAssertEqual(result.status, ScanExitContract.operationalFailure)
            guard !result.output.isEmpty else { return XCTFail("Missing JSON mapping-failure metadata") }
            let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: result.output) as? [String: Any])
            assertFailure(payload, fixture: fixture)
            XCTAssertFalse(String(data: result.output + result.errors, encoding: .utf8)?.contains(fixture.secret) == true)
        }
    }

    // WO-686@v1: diagnostic fallback never enables native or MCP reads of unmappable protected content.
    func testUnmappableNativeAndMCPReadsStayRefused() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let fixture = try makeFixture(in: root)
            let native = try command(["guard-read", fixture.path.path], root: root)
            XCTAssertNotEqual(native.status, 0)
            XCTAssertFalse(String(data: native.output + native.errors, encoding: .utf8)?.contains(fixture.secret) == true)
            let result = try mcp("pastewatch_read_file", path: fixture.path.path, root: root)
            XCTAssertEqual(result["isError"] as? Bool, true)
            let blocks = try XCTUnwrap(result["content"] as? [[String: Any]])
            XCTAssertFalse(blocks.contains { ($0["text"] as? String)?.contains(fixture.secret) == true })
        }
    }

    // WO-756@v2: advisory-only matches inside escaped JSON strings are reported at their token, never thrown.
    func testEscapedAdvisoryShapesScanAsCompleteWithTokenLocations() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { _ in
            for shape in advisoryShapes() {
                let matches = try DirectoryScanner.scanFileContentOrThrow(
                    content: shape.content, ext: "json", relativePath: shape.name + ".json", config: advisoryConfig()
                )
                XCTAssertEqual(Set(matches.map(\.type)), shape.types, shape.name)
                var offsets: Set<Int> = []
                for match in matches {
                    XCTAssertTrue(match.mutationAuthorizationSources.isEmpty, shape.name)
                    XCTAssertEqual(match.line, 1, shape.name)
                    offsets.insert(shape.content.utf8.distance(from: shape.content.startIndex, to: match.range.lowerBound))
                    // WO-756@v2: the range is the whole string token so its start equals the diagnostic byte offset.
                    let token = String(shape.content[match.range])
                    XCTAssertTrue(token.hasPrefix("\"") && token.hasSuffix("\""), shape.name)
                }
                XCTAssertEqual(offsets, Set(shape.tokenOffsets), shape.name)
            }
        }
    }

    // WO-756@v2: a directory of advisory-only escaped JSON is complete, so it never reaches the exit-2 refusal.
    func testEscapedAdvisoryDirectoryHasNoUnscannableMembers() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            let directory = try writeAdvisoryShapes(in: root)
            let report = try DirectoryScanner.scanWithStatistics(directory: directory.path, config: advisoryConfig())
            XCTAssertTrue(report.unscannableFiles.isEmpty)
            XCTAssertEqual(report.files.count, advisoryShapes().count)
            XCTAssertEqual(report.statistics.filesScanned, advisoryShapes().count)
        }
    }

    // WO-756@v2: CLI exit codes for these shapes are findings (6), never the unscannable operational failure (2).
    func testEscapedAdvisoryShapesExitWithFindingsNotOperationalFailure() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            try enableFilePathAdvisories()
            let directory = try writeAdvisoryShapes(in: root)
            for shape in advisoryShapes() {
                let path = directory.appendingPathComponent(shape.name + ".json").path
                let result = try command(["scan", "--file", path, "--check", "--format", "json"], root: root)
                XCTAssertEqual(result.status, ScanExitContract.findingsDetected, shape.name)
                let diagnostics = String(data: result.errors, encoding: .utf8) ?? ""
                XCTAssertFalse(diagnostics.contains("UNSCANNABLE"), shape.name)
            }
            let result = try command(["scan", "--dir", directory.path, "--check", "--format", "json"], root: root)
            XCTAssertEqual(result.status, ScanExitContract.findingsDetected)
            let diagnostics = String(data: result.errors, encoding: .utf8) ?? ""
            XCTAssertFalse(diagnostics.contains("UNSCANNABLE"))
            XCTAssertFalse(diagnostics.contains("Scan incomplete"))
        }
    }

    // WO-756@v2: MCP scan_file reports line and byte_offset for each token-located advisory.
    func testMCPScanFileReportsLineAndByteOffsetForEscapedAdvisories() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            try enableFilePathAdvisories()
            let directory = try writeAdvisoryShapes(in: root)
            for shape in advisoryShapes() {
                let path = directory.appendingPathComponent(shape.name + ".json").path
                let result = try mcpTool("pastewatch_scan_file", ["path": path], root: root)
                XCTAssertNil(result["isError"], shape.name)
                let blocks = try XCTUnwrap(result["content"] as? [[String: Any]], shape.name)
                guard blocks.count == 2 else { return XCTFail("Missing findings block for " + shape.name) }
                let findings = try XCTUnwrap(try decode(try XCTUnwrap(blocks[1]["text"] as? String)) as? [[String: Any]])
                XCTAssertEqual(Set(findings.compactMap { $0["byte_offset"] as? Int }), Set(shape.tokenOffsets), shape.name)
                XCTAssertTrue(findings.allSatisfy { $0["line"] as? Int == 1 }, shape.name)
            }
        }
    }

    // WO-756@v2: the protected read returns the file unmasked and lists each advisory as unmasked, never a refusal.
    func testMCPReadReturnsContentWithUnmaskedAdvisoriesForEscapedShapes() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            try enableFilePathAdvisories()
            let directory = try writeAdvisoryShapes(in: root)
            for shape in advisoryShapes() {
                let path = directory.appendingPathComponent(shape.name + ".json").path
                let result = try mcpTool("pastewatch_read_file", ["path": path, "min_severity": "low"], root: root)
                XCTAssertNil(result["isError"], shape.name)
                let blocks = try XCTUnwrap(result["content"] as? [[String: Any]], shape.name)
                let payload = try XCTUnwrap(try decode(try XCTUnwrap(blocks.first?["text"] as? String)) as? [String: Any])
                XCTAssertEqual(payload["content"] as? String, shape.content, shape.name)
                XCTAssertEqual((payload["redactions"] as? [Any])?.count, 0, shape.name)
                let advisories = try XCTUnwrap(payload["advisories"] as? [[String: Any]], shape.name)
                XCTAssertFalse(advisories.isEmpty, shape.name)
                XCTAssertTrue(advisories.allSatisfy { $0["disposition"] as? String == "advisory_unmasked" }, shape.name)
            }
        }
    }

    // WO-756@v2: fail-closed is kept; an intrinsic-format secret in an escaped token still refuses beside advisories.
    func testIntrinsicSecretInEscapedTokenStillRefusesAlongsideAdvisories() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            try enableFilePathAdvisories()
            let directory = root.appendingPathComponent("input", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let secret = "AIza" + String(repeating: "A", count: 35)
            let advisory = "\"see " + escapedSlashes("/home/example/docs/notes.md") + " now\""
            let content = "{\"note\":" + advisory + ",\"key\":\"\\u0041" + secret.dropFirst() + "\"}"
            let path = directory.appendingPathComponent("mixed.json")
            try Data(content.utf8).write(to: path)
            XCTAssertThrowsError(try DirectoryScanner.scanFileContentOrThrow(
                content: content, ext: "json", relativePath: "mixed.json", config: advisoryConfig()
            )) { error in
                XCTAssertTrue(error is StructuredMatchRangeError)
                XCTAssertFalse(error.localizedDescription.contains(secret))
            }
            let scan = try command(["scan", "--file", path.path, "--check", "--format", "json"], root: root)
            XCTAssertEqual(scan.status, ScanExitContract.operationalFailure)
            XCTAssertTrue((String(data: scan.errors, encoding: .utf8) ?? "").contains("UNSCANNABLE"))
            let read = try mcpTool("pastewatch_read_file", ["path": path.path], root: root)
            XCTAssertEqual(read["isError"] as? Bool, true)
            let blocks = try XCTUnwrap(read["content"] as? [[String: Any]])
            XCTAssertFalse(blocks.contains { ($0["text"] as? String)?.contains(secret) == true })
        }
    }

    // WO-756@v2: File Path and keyword-pattern Credential are off by default; fixtures opt in as the operator's config does.
    private func advisoryConfig() -> PastewatchConfig {
        TestConfigHelper.configWithAmbiguousAdvisories([.filePath, .credential])
    }

    // WO-756@v2: subprocess scans read the scoped global config file, so they enable the same classes.
    private func enableFilePathAdvisories() throws {
        try JSONEncoder().encode(advisoryConfig()).write(to: PastewatchConfig.configPath)
    }

    // WO-756@v2: JSON escapes the slashes so the decoded path cannot be found verbatim in the source bytes.
    private func escapedSlashes(_ path: String) -> String { path.replacingOccurrences(of: "/", with: "\\/") }

    // WO-756@v2: token offsets are expected UTF-8 positions of the string tokens that carry advisories.
    private struct AdvisoryShape {
        let name: String
        let content: String
        let tokenOffsets: [Int]
        let types: Set<SensitiveDataType>
    }

    // WO-756@v2: placeholders only, assembled from fragments: hook fixture, tokencontrol report, task export.
    private func advisoryShapes() -> [AdvisoryShape] {
        let prefix = jsonPrefix()
        let note = "\"see " + escapedSlashes("/home/example/docs/notes.md") + " now\""
        let hook = prefix + note + "}"
        let worktree = "\"" + escapedSlashes("/home/example/wt/repo-t1") + "\""
        let log = "\"" + escapedSlashes("/var/example/logs/t2.log") + "\""
        let report = prefix + "{\"run\":\"r-1\",\"tasks\":[{\"id\":\"t1\",\"worktree\":" + worktree
            + ",\"status\":\"done\"},{\"id\":\"t2\",\"log\":" + log + "}]}}"
        // WO-756@v2: the key-aware branch stays fail-closed (pinned elsewhere), so this export carries a keyword-pattern Credential.
        let secretFile = "\"hmac header auth: " + escapedSlashes("tok/en12345678") + " now\""
        let export = "{\"task\":\"t-1\",\"note\":" + secretFile + "}"
        return [
            AdvisoryShape(name: "hook-fixture", content: hook, tokenOffsets: [utf8Offset(of: note, in: hook)],
                          types: [.filePath]),
            AdvisoryShape(name: "tokencontrol-report", content: report,
                          tokenOffsets: [utf8Offset(of: worktree, in: report), utf8Offset(of: log, in: report)],
                          types: [.filePath]),
            AdvisoryShape(name: "task-export", content: export, tokenOffsets: [utf8Offset(of: secretFile, in: export)],
                          types: [.credential])
        ]
    }

    // WO-756@v2: expected offsets are measured in bytes, matching the diagnostic contract.
    private func utf8Offset(of token: String, in content: String) -> Int {
        guard let range = content.range(of: token) else { return -1 }
        return content.utf8.distance(from: content.startIndex, to: range.lowerBound)
    }

    // WO-756@v2: one directory holds every acceptance shape for the scan --dir and MCP checks.
    private func writeAdvisoryShapes(in root: URL) throws -> URL {
        let directory = root.appendingPathComponent("advisory-input", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        for shape in advisoryShapes() {
            try Data(shape.content.utf8).write(to: directory.appendingPathComponent(shape.name + ".json"))
        }
        return directory
    }

    // WO-756@v2: MCP calls here need extra arguments such as min_severity, which the path-only helper lacks.
    private func mcpTool(_ name: String, _ arguments: [String: Any], root: URL) throws -> [String: Any] {
        let request: [String: Any] = ["jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": ["name": name, "arguments": arguments]]
        var input = try JSONSerialization.data(withJSONObject: request)
        input.append(0x0A)
        let response = try command(["mcp"], root: root, input: input)
        XCTAssertEqual(response.status, 0)
        let envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: response.output) as? [String: Any])
        return try XCTUnwrap(envelope["result"] as? [String: Any])
    }

    // WO-686@v1: assertions inspect type, severity and location rather than matched values.
    private func assertFailure(_ payload: [String: Any], fixture: Fixture, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(payload["unscannable"] as? Bool, true, file: file, line: line)
        let findings = payload["findings"] as? [[String: Any]]
        XCTAssertEqual(findings?.count, 1, file: file, line: line)
        XCTAssertEqual(findings?.first?["type"] as? String, fixture.type, file: file, line: line)
        XCTAssertEqual(findings?.first?["severity"] as? String, fixture.severity, file: file, line: line)
        XCTAssertEqual(findings?.first?["line"] as? Int, 1, file: file, line: line)
        XCTAssertEqual(findings?.first?["byte_offset"] as? Int, fixture.byteOffset, file: file, line: line)
        XCTAssertNil(findings?.first?["value"], file: file, line: line)
    }

    // WO-686@v1: JSON escapes prevent exact source mapping while an earlier astral scalar proves UTF-8 offsets.
    private func makeFixture(in root: URL, healthyFinding: Bool = true) throws -> Fixture {
        let directory = root.appendingPathComponent("input", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let secret = "AIza" + String(repeating: "A", count: 35)
        let match = try XCTUnwrap(DetectionRules.scan(secret, config: .defaultConfig).first)
        let prefix = jsonPrefix()
        let content = prefix + "\"\\u0041" + secret.dropFirst() + "\"}"
        let path = directory.appendingPathComponent("a-unmappable.json")
        try Data(content.utf8).write(to: path)
        try Data("ordinary text\n".utf8).write(to: directory.appendingPathComponent("b-clean.md"))
        try Data("<root>ordinary text</root>\n".utf8).write(to: directory.appendingPathComponent("c-clean.xml"))
        if healthyFinding {
            let other = "AIza" + String(repeating: "B", count: 35)
            try Data(other.utf8).write(to: directory.appendingPathComponent("d-healthy.txt"))
        }
        return Fixture(directory: directory, path: path, content: content, secret: secret,
                       type: match.displayName, severity: match.effectiveSeverity.rawValue, byteOffset: prefix.utf8.count)
    }

    // WO-686@v1: runtime Unicode avoids source literals and distinguishes byte offsets from character counts.
    private func jsonPrefix() -> String { "{\"metadata\":\"\u{1F642}\",\"payload\":" }

    // WO-686@v1: child fixtures share only the scoped DEBUG configuration, never operator files.
    private func command(_ arguments: [String], root: URL, input: Data = Data()) throws -> CommandResult {
        let repository = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let process = Process()
        process.executableURL = repository.appendingPathComponent(".build/debug/PastewatchCLI")
        process.arguments = arguments
        process.currentDirectoryURL = root
        process.environment = TestConfigHelper.subprocessEnvironment(["PATH": "/usr/bin:/bin"])
        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        stdin.fileHandleForWriting.write(input)
        try stdin.fileHandleForWriting.close()
        let output = stdout.fileHandleForReading.readDataToEndOfFile()
        let errors = stderr.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return CommandResult(status: process.terminationStatus, output: output, errors: errors)
    }

    // WO-686@v1: MCP responses are privately captured and only diagnostic metadata enters assertions.
    private func mcp(_ name: String, path: String, root: URL) throws -> [String: Any] {
        let request: [String: Any] = ["jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": ["name": name, "arguments": ["path": path]]]
        var input = try JSONSerialization.data(withJSONObject: request)
        input.append(0x0A)
        let response = try command(["mcp"], root: root, input: input)
        XCTAssertEqual(response.status, 0)
        let envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: response.output) as? [String: Any])
        return try XCTUnwrap(envelope["result"] as? [String: Any])
    }

    // WO-686@v1: structured diagnostics are decoded with Foundation rather than textual field extraction.
    private func decode(_ text: String) throws -> Any { try JSONSerialization.jsonObject(with: Data(text.utf8)) }

    // WO-686@v1: fixture secrets stay in memory and captured streams, never assertion messages.
    private struct Fixture {
        let directory: URL
        let path: URL
        let content: String
        let secret: String
        let type: String
        let severity: String
        let byteOffset: Int
    }

    // WO-686@v1: subprocess streams are named without a large tuple or diagnostic value interpolation.
    private struct CommandResult {
        let status: Int32
        let output: Data
        let errors: Data
    }
}
