import Foundation
import XCTest
@testable import PastewatchCore

// WO-689@v2: identical synthetic lines separate file-format recognition from source and pathless behaviour.
final class ConfigFormatCredentialTests: XCTestCase {
    // WO-689@v2: assemble keywords and value shapes separately so test source contains no credential assignment.
    private var keyword: String { ["pass", "word"].joined() }
    private var configValues: [String] { [["Summer", ".Breeze", "2024"], ["Secret", "(", "2024", ")"]].map { $0.joined() } }

    // WO-689@v2: only the closed config-format set can remove the source-reference exclusion at end of line.
    func testConfigFormatsReportDottedAndCallShapedValues() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { _ in
            let config = TestConfigHelper.configWithAmbiguousAdvisories([.credential])
            for ext in ["toml", "env", "ini", "conf", "cfg", "properties", "yaml", "yml", "TOML", "ENV"] {
                for value in configValues {
                    let source = keyword + ": " + value + " \t\n"
                    let matches = try scan(source, ext: ext, config: config)
                    XCTAssertEqual(matches.count, 1, "type=Credential format=\(ext) count")
                    XCTAssertEqual(matches.first?.effectiveSeverity, .critical, "type=Credential format=\(ext) severity")
                    let decision = MCPReadDecision.evaluate(matches: matches, content: source, config: config,
                                                          minimumSeverity: .high, filePath: "fixture." + ext)
                    XCTAssertTrue(decision.authorized.isEmpty)
                    XCTAssertEqual(decision.reportedAdvisories.count, 1)
                }
            }
        }
    }

    // WO-689@v2: source files and callers without a format retain their existing false-negative tradeoff.
    func testSourceAndPathlessInputsKeepReferenceExclusions() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { _ in
            let config = TestConfigHelper.configWithAmbiguousAdvisories([.credential])
            for value in configValues {
                let source = keyword + ": " + value + "\n"
                for ext in ["swift", "js", "go", "py", "ts", "txt", "md", ""] {
                    XCTAssertEqual(try scan(source, ext: ext, config: config).count, 0, "type=Credential source format=\(ext)")
                }
                let raw = try DetectionRules.scanFileIOOrThrow(source, config: config)
                XCTAssertEqual(raw.filter { $0.type == .credential }.count, 0, "type=Credential pathless count")
            }
        }
    }

    // WO-689@v2: parsed values containing their own assignment need the same explicit format as raw file fallbacks.
    func testParsedYAMLValuesCarryFormatToKeywordDetection() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { _ in
            let config = TestConfigHelper.configWithAmbiguousAdvisories([.credential])
            for value in configValues {
                let source = "entry: " + keyword + ": " + value + "\n"
                XCTAssertEqual(try scan(source, ext: "yaml", config: config).count, 1, "type=Credential parsed-value count")
            }
        }
    }

    // WO-689@v2: quoting, placeholders and uppercase environment names stay on the unchanged value validator.
    func testQuotedValuesAndReferencePlaceholdersKeepExistingRules() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { _ in
            let config = TestConfigHelper.configWithAmbiguousAdvisories([.credential])
            let literal = ["harbor", "quartz", "29"].joined()
            let references = [["place", "holder"].joined(), ["APP", "PASSWORD"].joined(separator: "_"),
                              "${" + ["DB", "PASSWORD"].joined(separator: "_") + "}"]
            for ext in ["toml", "env"] {
                let quoted = keyword + ": \"" + literal + "\"\n"
                let positive = try scan(quoted, ext: ext, config: config)
                XCTAssertEqual(positive.count, 1)
                XCTAssertEqual(positive.first?.effectiveSeverity, .critical)
                for reference in references {
                    XCTAssertEqual(try scan(keyword + ": " + reference + "\n", ext: ext, config: config).count, 0)
                }
            }
        }
    }

    // WO-689@v2: format context cannot bypass existing call, template or source-delimiter exclusions.
    func testOtherExclusionsAndNonEndOfLineReferencesStayUnchanged() throws {
        try TestConfigHelper.withIsolatedGlobalConfig { _ in
            let config = TestConfigHelper.configWithAmbiguousAdvisories([.credential])
            let expressions = ["resolveCredential(),", "p.cfg.Credential}", "getenv(\"APP_VALUE\")"]
                + configValues.map { $0 + " # comment" }
            for ext in ["toml", "env"] {
                for expression in expressions {
                    XCTAssertEqual(try scan(keyword + ": " + expression + "\n", ext: ext, config: config).count, 0)
                }
                // WO-689@v2: the existing dotenv key-aware path already reports a value-only call.
                XCTAssertEqual(try scan(keyword + "=readValue()\n", ext: ext, config: config).count, ext == "env" ? 1 : 0)
            }
        }
    }

    // WO-689@v2: native Read reports recognized ambiguous values without blocking, replacing or echoing them.
    func testGuardReadReportsConfigCredentialAsAdvisory() throws {
        let binary = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(".build/debug/PastewatchCLI")
        try TestConfigHelper.withIsolatedGlobalConfig { root in
            try TestConfigHelper.ensureProjectConfig(in: root)
            let config = TestConfigHelper.configWithAmbiguousAdvisories([.credential])
            try JSONEncoder().encode(config).write(to: root.appendingPathComponent(".pastewatch.json"))
            let value = configValues[0]
            let target = root.appendingPathComponent(".env")
            let before = Data((keyword + ": " + value + "\n").utf8)
            try before.write(to: target)
            let result = try runGuardRead(binary: binary, target: target, root: root)
            XCTAssertEqual(result.status, 0)
            XCTAssertTrue(result.stdout.isEmpty)
            XCTAssertTrue(result.stderr.contains("ADVISORY: Credential line 1 count=1"))
            XCTAssertFalse(result.stderr.contains("BLOCKED"))
            XCTAssertFalse(result.stderr.contains(value))
            XCTAssertFalse(result.stderr.contains("__PW_"))
            XCTAssertTrue(try Data(contentsOf: target).elementsEqual(before))
        }
    }

    // WO-689@v2: focused assertions expose only type, format and count, never matched fixture values.
    private func scan(_ source: String, ext: String, config: PastewatchConfig) throws -> [DetectedMatch] {
        try DirectoryScanner.scanFileContentOrThrow(content: source, ext: ext, relativePath: "fixture." + ext,
                                                   config: config).filter { $0.type == .credential }
    }

    // WO-689@v2: command output remains private until metadata-only assertions inspect it.
    private struct CommandResult {
        let status: Int32
        let stdout: String
        let stderr: String
    }

    // WO-689@v2: regular-file capture avoids pipe backpressure and a bounded exit prevents test hangs.
    private func runGuardRead(binary: URL, target: URL, root: URL) throws -> CommandResult {
        let outputURL = root.appendingPathComponent("guard-stdout.txt")
        let errorURL = root.appendingPathComponent("guard-stderr.txt")
        try Data().write(to: outputURL)
        try Data().write(to: errorURL)
        let output = try FileHandle(forWritingTo: outputURL)
        let errors = try FileHandle(forWritingTo: errorURL)
        defer { try? output.close(); try? errors.close() }
        let process = Process()
        process.executableURL = binary
        process.arguments = ["guard-read", target.path]
        process.currentDirectoryURL = root
        process.environment = TestConfigHelper.subprocessEnvironment()
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = output
        process.standardError = errors
        let exited = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in exited.signal() }
        try process.run()
        let completed = exited.wait(timeout: .now() + 10) == .success
        if !completed {
            kill(process.processIdentifier, SIGKILL)
            XCTAssertEqual(exited.wait(timeout: .now() + 5), .success, "guard-read did not terminate")
        }
        XCTAssertTrue(completed, "guard-read exceeded its bounded wait")
        return CommandResult(status: process.terminationStatus,
                             stdout: try String(contentsOf: outputURL, encoding: .utf8),
                             stderr: try String(contentsOf: errorURL, encoding: .utf8))
    }
}
