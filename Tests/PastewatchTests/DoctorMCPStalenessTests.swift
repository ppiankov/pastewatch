import Foundation
import XCTest
@testable import PastewatchCLI
@testable import PastewatchCore

// WO-671@v2: stale-server diagnostics use fixture processes and clocks, not the host process table.
final class DoctorMCPStalenessTests: XCTestCase {
    // WO-703@v2: process age cannot prove executable freshness, including replacement with preserved metadata.
    func testEveryServerHasTheSameUnverifiedExplanation() throws {
        let doctor = try Doctor.parse([])
        let processes = [
            MCPProcessSnapshot(pid: 17, startedAt: instant(10)),
            MCPProcessSnapshot(pid: 18, startedAt: instant(30)),
            MCPProcessSnapshot(pid: 19, startedAt: nil),
        ]
        var clockCalls = 0
        let rows = doctor.checkMCPProcesses(processList: { processes }, clock: {
            clockCalls += 1
            return self.instant(80)
        })
        XCTAssertEqual(clockCalls, 1)
        XCTAssertEqual(rows.count, 4)
        XCTAssertEqual(rows[0].status, "info")
        XCTAssertEqual(rows[0].detail, "3 running; freshness unverified")
        for row in rows.dropFirst() {
            XCTAssertEqual(row.status, "info")
            XCTAssertTrue(row.detail.contains("running; executable freshness unverified"))
            XCTAssertTrue(row.detail.contains("checks its own executable on every tool call"))
            XCTAssertTrue(row.detail.contains("refuses if it was replaced"))
            XCTAssertTrue(row.detail.contains("reconnect MCP or restart the agent session"))
        }
        XCTAssertFalse(rows.contains { $0.detail.contains("started before the installed binary") })
        XCTAssertFalse(rows.contains { $0.detail.contains("server version") })
        XCTAssertTrue(rows[3].detail.contains("reconnect"))
    }

    // WO-703@v2: age and process flags remain useful metadata without supporting a freshness verdict.
    func testCurrentServerRetainsFlagDetailsAndUsesInjectedClock() throws {
        let doctor = try Doctor.parse([])
        let process = MCPProcessSnapshot(pid: 21, startedAt: instant(20),
                                         minimumSeverity: "medium", auditLog: "/tmp/fixture-audit.log")
        let rows = doctor.checkMCPProcesses(processList: { [process] }, clock: { self.instant(80) })
        XCTAssertEqual(rows[0].status, "info")
        XCTAssertEqual(rows[0].detail, "1 running; freshness unverified")
        XCTAssertEqual(rows[1].status, "info")
        XCTAssertTrue(rows[1].detail.contains("freshness unverified"))
        XCTAssertTrue(rows[1].detail.contains("min-severity=medium, audit-log=/tmp/fixture-audit.log"))
        XCTAssertTrue(rows[1].detail.contains("age-seconds=60"))
    }

    // WO-703@v2: unknown start metadata has the same unverified verdict as every other running server.
    func testUnknownStartAndVersionDoNotClaimFreshness() throws {
        let doctor = try Doctor.parse([])
        let rows = doctor.checkMCPProcesses(processList: { [MCPProcessSnapshot(pid: 22, startedAt: nil)] },
                                           clock: { self.instant(80) })
        XCTAssertEqual(rows[1].status, "info")
        XCTAssertTrue(rows[1].detail.contains("freshness unverified"))
        XCTAssertTrue(rows[1].detail.contains("reconnect MCP"))
    }

    // WO-703@v2: every inventory outcome is enumerated so an aggregate cannot promote unverified servers to ok.
    func testInventoryOutcomesNeverClaimRunningServersAreOK() throws {
        let doctor = try Doctor.parse([])
        let server = MCPProcessSnapshot(pid: 29, startedAt: instant(10))
        let inventories: [[MCPProcessSnapshot]] = [[], [server], [server, MCPProcessSnapshot(pid: 30, startedAt: nil)]]
        for inventory in inventories {
            let rows = doctor.checkMCPProcesses(processList: { inventory }, clock: { self.instant(80) })
            XCTAssertEqual(rows.count, inventory.count + 1)
            XCTAssertEqual(rows[0].status, "info")
            XCTAssertFalse(rows.contains { $0.status == "ok" })
            if !inventory.isEmpty {
                XCTAssertEqual(rows[0].detail, "\(inventory.count) running; freshness unverified")
            }
        }
        let failed = doctor.checkMCPProcesses(processList: { throw POSIXError(.EPERM) })
        XCTAssertEqual(failed.count, 1)
        XCTAssertEqual(failed[0].status, "warn")
        XCTAssertFalse(failed.contains { $0.status == "ok" })
    }

    // WO-671@v2: a failed inventory cannot silently masquerade as an empty process list.
    func testUnavailableProcessInventoryWarns() throws {
        let doctor = try Doctor.parse([])
        let rows = doctor.checkMCPProcesses(processList: { throw POSIXError(.EPERM) },
                                           clock: { self.instant(80) })
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows[0].status, "warn")
        XCTAssertTrue(rows[0].detail.contains("unable to inspect"))
        XCTAssertFalse(rows[0].detail.contains("no MCP"))
    }

    // WO-671@v2: an empty injected inventory remains informational and never fabricates stale PIDs.
    func testNoServerProcessesRemainsInformational() throws {
        let doctor = try Doctor.parse([])
        let rows = doctor.checkMCPProcesses(processList: { [] }, clock: { self.instant(80) })
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows[0].status, "info")
        XCTAssertEqual(rows[0].detail, "no MCP server processes found")
    }

    // WO-671@v2: portable ps dates tolerate padded days and only match an executable/subcommand pair.
    func testProcessSnapshotParsingExcludesShellLookalikes() throws {
        let doctor = try Doctor.parse([])
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE MMM d HH:mm:ss yyyy"
        let prefix = " 31 Mon Oct  5 06:30:00 2026 "
        let snapshot = try XCTUnwrap(doctor.parseMCPProcess(
            prefix + "/opt/pastewatch-cli mcp --min-severity medium --audit-log /tmp/fixture.log", dateFormatter: formatter
        ))
        XCTAssertEqual(snapshot.pid, 31)
        XCTAssertEqual(snapshot.startedAt, formatter.date(from: "Mon Oct 5 06:30:00 2026"))
        XCTAssertEqual(snapshot.minimumSeverity, "medium")
        XCTAssertEqual(snapshot.auditLog, "/tmp/fixture.log")
        XCTAssertNotNil(doctor.parseMCPProcess(prefix + "/build/PastewatchCLI mcp", dateFormatter: formatter))
        for command in ["/bin/sh -c pastewatch-cli mcp", "/opt/pastewatch-cli doctor", "/opt/other mcp"] {
            XCTAssertNil(doctor.parseMCPProcess(prefix + command, dateFormatter: formatter))
        }
    }

    // WO-671@v2: timestamp fixtures are independent of host load, locale and installed binary age.
    private func instant(_ seconds: TimeInterval) -> Date {
        Date(timeIntervalSince1970: seconds)
    }
}
