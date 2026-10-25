import Foundation
import XCTest
@testable import PastewatchCLI
@testable import PastewatchCore
#if os(Linux)
import Glibc
#else
import Darwin
#endif

// WO-730@v2: copied executables keep real kernel identity observable without replacing an installed binary.
final class RunningExecutableIdentityTests: XCTestCase {
    private let reader = SystemRunningExecutableIdentityReader()
    private static let waitNanoseconds: UInt64 = 5_000_000_000
    private static let pollMicroseconds: useconds_t = 10_000
    private static let compilerWait: DispatchTimeInterval = .seconds(10)
    private static let terminationWait: DispatchTimeInterval = .seconds(5)

    // WO-730@v2: unchanged identity is observable but cannot establish the server's startup baseline.
    func testAUnmodifiedExecutableRemainsUnverified() throws {
        let fixture = try makeFixture()
        XCTAssertEqual(reader.runningIdentity(pid: fixture.child.pid), fixture.original.observation)
        XCTAssertEqual(reader.invocationPath(pid: fixture.child.pid), fixture.invoked.path)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: false)
    }

    // WO-730@v2: preserving timestamps does not preserve the executable vnode after a replacement.
    func testBRenameAndCopyWithPreservedMtimeIsObservedStale() throws {
        let fixture = try makeFixture()
        let old = fixture.root.appendingPathComponent("old executable")
        let modified = Date(timeIntervalSince1970: 1_700_000_000)
        try FileManager.default.setAttributes([.modificationDate: modified], ofItemAtPath: fixture.executable.path)
        try FileManager.default.moveItem(at: fixture.executable, to: old)
        try FileManager.default.copyItem(at: old, to: fixture.executable)
        try FileManager.default.setAttributes([.modificationDate: modified], ofItemAtPath: fixture.executable.path)
        XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: fixture.executable.path)[.modificationDate] as? Date, modified)
        XCTAssertNotEqual(try reader.fileIdentity(at: fixture.executable.path).inode, fixture.original.inode)
        XCTAssertEqual(reader.runningIdentity(pid: fixture.child.pid), fixture.original.observation)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: true)
    }

    // WO-730@v2: a literal '(deleted)' decoy must never replace the kernel-held identity of an unlinked executable.
    func testCUnlinkAndRecreateIgnoresDeletedSuffixDecoy() throws {
        let fixture = try makeFixture()
        try FileManager.default.removeItem(at: fixture.executable)
        try FileManager.default.copyItem(at: fixture.sourceExecutable, to: fixture.executable)
        let decoy = fixture.executable.path + " (deleted)"
        try Data("not an executable\n".utf8).write(to: URL(fileURLWithPath: decoy))
        let decoyIdentity = try reader.fileIdentity(at: decoy)
        XCTAssertNotEqual(decoyIdentity.inode, fixture.original.inode)
        XCTAssertEqual(reader.runningIdentity(pid: fixture.child.pid), fixture.original.observation)
        XCTAssertNotEqual(reader.runningIdentity(pid: fixture.child.pid), decoyIdentity.observation)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: true)
    }

    // WO-730@v2: the absolute invocation retains its symlink even after the original Cellar directory disappears.
    func testDCellarSymlinkSwapAndOriginalRemovalIsObservedStale() throws {
        let fixture = try makeFixture(cellar: true)
        let replacement = fixture.root.appendingPathComponent("Cellar/2.0/probe")
        try FileManager.default.createDirectory(at: replacement.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: fixture.executable, to: replacement)
        try FileManager.default.removeItem(at: fixture.invoked)
        try FileManager.default.createSymbolicLink(at: fixture.invoked, withDestinationURL: replacement)
        try FileManager.default.removeItem(at: fixture.executable.deletingLastPathComponent())
        XCTAssertEqual(reader.invocationPath(pid: fixture.child.pid), fixture.invoked.path)
        XCTAssertEqual(reader.runningIdentity(pid: fixture.child.pid), fixture.original.observation)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: true)
    }

    #if !os(Linux)
    // WO-730@v2: a low-address read-only data mapping must not masquerade as the executable's RX vnode.
    func testEReadOnlyMappingCannotBecomeExecutableIdentity() throws {
        let fixture = try makeFixture()
        let dataFile = fixture.root.appendingPathComponent("mapped data")
        let pageSize = Int(getpagesize())
        try Data(repeating: 32, count: pageSize).write(to: dataFile)
        let descriptor = open(dataFile.path, O_RDONLY)
        guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(descriptor) }
        let lowAddressHint: UInt = 0x1_0000_0000
        let mapped = mmap(UnsafeMutableRawPointer(bitPattern: lowAddressHint), pageSize, PROT_READ, MAP_PRIVATE, descriptor, 0)
        guard mapped != MAP_FAILED else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { munmap(mapped, pageSize) }
        let ownPath = try XCTUnwrap(reader.invocationPath(pid: getpid()))
        let own = try reader.fileIdentity(at: ownPath)
        let dataIdentity = try reader.fileIdentity(at: dataFile.path)
        XCTAssertNotEqual(own.inode, dataIdentity.inode)
        // WO-730@v2: mmap hints are not promises, so examine the real candidate even when it lies above the executable.
        var dataRegion = proc_regionwithpathinfo()
        let bufferSize = Int32(MemoryLayout<proc_regionwithpathinfo>.stride)
        let received = proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, UInt64(UInt(bitPattern: mapped)), &dataRegion, bufferSize)
        XCTAssertEqual(received, bufferSize)
        XCTAssertEqual(dataRegion.prp_vip.vip_vi.vi_stat.vst_ino, dataIdentity.inode)
        XCTAssertNil(reader.executableRegionIdentity(dataRegion, excluding: try reader.fileIdentity(at: "/usr/lib/dyld")))
        XCTAssertEqual(reader.runningIdentity(pid: getpid()), own.observation)
        XCTAssertNotEqual(reader.runningIdentity(pid: getpid()), dataIdentity.observation)
    }
    #endif

    // WO-730@v2: reserved and nonexistent PIDs must never yield a guessed executable identity.
    func testFUnavailablePIDsCannotBeVerified() {
        for pid: Int32 in [1, Int32.max] {
            guard case .cannotVerify = reader.runningIdentity(pid: pid) else {
                return XCTFail("unexpected identity for unavailable process")
            }
            XCTAssertNil(reader.invocationPath(pid: pid))
        }
    }

    // WO-730@v2: relative exec paths and argv[0] cannot be resolved through the observer's PATH or current directory.
    func testGBareAndRelativeArgvZeroRemainUnverified() throws {
        for argument in ["probe", "relative/probe"] {
            let fixture = try makeFixture(argvZero: argument, invocation: .relative)
            XCTAssertEqual(reader.runningIdentity(pid: fixture.child.pid), fixture.original.observation)
            XCTAssertNil(reader.invocationPath(pid: fixture.child.pid))
            try assertVerdict(pid: fixture.child.pid, reader: reader, stale: false)
        }
    }

    #if !os(Linux)
    // WO-730@v2: a launcher's PATH search is recorded by the kernel even when argv[0] is bare.
    func testHPathLookupUsesKernelExecPathForCellarSwap() throws {
        let fixture = try makeFixture(argvZero: "probe", cellar: true, invocation: .pathLookup)
        XCTAssertEqual(reader.invocationPath(pid: fixture.child.pid), fixture.invoked.path)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: false)
        let replacement = fixture.root.appendingPathComponent("Cellar/2.0/probe")
        try FileManager.default.createDirectory(at: replacement.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(at: fixture.executable, to: replacement)
        try FileManager.default.removeItem(at: fixture.invoked)
        try FileManager.default.createSymbolicLink(at: fixture.invoked, withDestinationURL: replacement)
        try FileManager.default.removeItem(at: fixture.executable.deletingLastPathComponent())
        XCTAssertEqual(reader.invocationPath(pid: fixture.child.pid), fixture.invoked.path)
        XCTAssertEqual(reader.runningIdentity(pid: fixture.child.pid), fixture.original.observation)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: true)
    }

    // WO-730@v2: absolute argv[0] remains usable when the kernel-recorded exec path is relative.
    func testIRelativeExecPathFallsBackToAbsoluteArgvZero() throws {
        let fixture = try makeFixture(invocation: .relative)
        XCTAssertEqual(reader.invocationPath(pid: fixture.child.pid), fixture.invoked.path)
        try assertVerdict(pid: fixture.child.pid, reader: reader, stale: false)
    }
    #endif

    // WO-730@v2: overlay/backing-device differences cannot prove that either equal or different inodes are stale.
    func test2DifferentDevicesRemainUnverified() throws {
        for inode: UInt64 in [10, 11] {
            let evidence = InjectedIdentityReader(running: .identified(inode: 10, device: 1),
                                                  current: ExecutableFileIdentity(inode: inode, device: 2))
            try assertVerdict(pid: 42, reader: evidence, stale: false)
        }
    }

    // WO-730@v2: missing paths are positive stale evidence; permission errors and missing observations are not.
    func testObservationFailuresAndMissingInvocationPathNeverProduceOK() throws {
        for failure in [POSIXErrorCode.ENOENT, .ENOTDIR, .EPERM] {
            let evidence = InjectedIdentityReader(running: .identified(inode: 10, device: 1), failure: failure)
            try assertVerdict(pid: 42, reader: evidence, stale: failure != .EPERM)
        }
        let unavailable = InjectedIdentityReader(running: .cannotVerify(reason: "unavailable"))
        try assertVerdict(pid: 42, reader: unavailable, stale: false)
    }

    // WO-730@v2: all observed verdicts preserve the no-ok aggregate and existing reconnect instruction.
    private func assertVerdict(pid: Int32, reader: any RunningExecutableIdentityReading, stale: Bool,
                               file: StaticString = #filePath, line: UInt = #line) throws {
        let doctor = try Doctor.parse([])
        let rows = doctor.checkMCPProcesses(processList: { [MCPProcessSnapshot(pid: Int(pid), startedAt: nil)] },
                                           identityReader: reader)
        XCTAssertEqual(rows.count, 2, file: file, line: line)
        XCTAssertFalse(rows.contains { $0.status == "ok" }, file: file, line: line)
        XCTAssertEqual(rows[0].status, stale ? "warn" : "info", file: file, line: line)
        XCTAssertEqual(rows[1].status, stale ? "warn" : "info", file: file, line: line)
        XCTAssertEqual(rows[1].detail.contains("stale (observed)"), stale, file: file, line: line)
        XCTAssertTrue(rows[1].detail.contains("reconnect MCP or restart the agent session"), file: file, line: line)
        if !stale {
            XCTAssertTrue(rows[1].detail.contains("running; executable freshness unverified"), file: file, line: line)
        }
    }

    // WO-730@v2: each child uses a private copied executable on the build filesystem and is always reaped in teardown.
    private func makeFixture(argvZero: String? = nil, cellar: Bool = false,
                             invocation: FixtureInvocation = .absolute) throws -> ExecutableFixture {
        let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent(".build/identity fixture-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock { try FileManager.default.removeItem(at: root) }
        let executable = root.appendingPathComponent(cellar ? "Cellar/1.0/probe" : "probe")
        try FileManager.default.createDirectory(at: executable.deletingLastPathComponent(), withIntermediateDirectories: true)
        let sourceExecutable = try buildFixtureExecutable(root: root)
        try FileManager.default.copyItem(at: sourceExecutable, to: executable)
        // WO-730@v2: PATH fixtures own their bin directory and never use the observer's search path.
        let invoked = invocation == .pathLookup ? root.appendingPathComponent("bin/probe") :
            (cellar ? root.appendingPathComponent("current") : executable)
        if invoked != executable {
            try FileManager.default.createDirectory(at: invoked.deletingLastPathComponent(), withIntermediateDirectories: true)
            try FileManager.default.createSymbolicLink(at: invoked, withDestinationURL: executable)
        }
        let original = try reader.fileIdentity(at: executable.path)
        let launchPath: String
        switch invocation {
        case .absolute: launchPath = invoked.path
        case .relative:
            launchPath = ([".build", root.lastPathComponent] + invoked.pathComponents.dropFirst(root.pathComponents.count))
                .joined(separator: "/")
        case .pathLookup: launchPath = invoked.lastPathComponent
        }
        let searchPath = invocation == .pathLookup ? invoked.deletingLastPathComponent().path : nil
        let child = try IdentityChild(executable: launchPath, argvZero: argvZero ?? invoked.path, searchPath: searchPath)
        addTeardownBlock { XCTAssertTrue(child.stop(), "child did not terminate within the bounded teardown") }
        guard child.waitForReadiness() else {
            throw NSError(domain: "RunningExecutableIdentityTests", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "child did not finish startup within the bounded wait"])
        }
        let deadline = DispatchTime.now().uptimeNanoseconds + Self.waitNanoseconds
        while DispatchTime.now().uptimeNanoseconds < deadline {
            if case .identified = reader.runningIdentity(pid: child.pid) {
                return ExecutableFixture(root: root, sourceExecutable: sourceExecutable, executable: executable,
                                         invoked: invoked, child: child, original: original)
            }
            usleep(Self.pollMicroseconds)
        }
        throw NSError(domain: "RunningExecutableIdentityTests", code: 1,
                      userInfo: [NSLocalizedDescriptionKey: "child identity unavailable within the bounded wait"])
    }

    // WO-730@v2: invocation forms explicitly distinguish kernel exec-path evidence from argv[0].
    private enum FixtureInvocation {
        case absolute
        case relative
        case pathLookup
    }

    // WO-730@v2: a local test executable avoids macOS platform-signature restrictions on copied system tools.
    private func buildFixtureExecutable(root: URL) throws -> URL {
        let source = root.appendingPathComponent("probe.c")
        let executable = root.appendingPathComponent("compiled probe")
        let program = """
        #include <errno.h>
        #include <unistd.h>
        // WO-730@v2: echo readiness, then remain blocked on the test-owned input pipe.
        int main(void) {
            char bytes[64];
            for (;;) {
                ssize_t count = read(STDIN_FILENO, bytes, sizeof(bytes));
                if (count == 0) return 0;
                if (count < 0) { if (errno == EINTR) continue; return 1; }
                ssize_t offset = 0;
                while (offset < count) {
                    ssize_t sent = write(STDOUT_FILENO, bytes + offset, (size_t)(count - offset));
                    if (sent < 0 && errno == EINTR) continue;
                    if (sent <= 0) return 2;
                    offset += sent;
                }
            }
        }
        """
        try Data(program.utf8).write(to: source)
        let compiler = Process()
        compiler.executableURL = URL(fileURLWithPath: "/usr/bin/clang")
        compiler.arguments = [source.path, "-o", executable.path]
        compiler.standardInput = FileHandle.nullDevice
        compiler.standardOutput = FileHandle.nullDevice
        compiler.standardError = FileHandle.nullDevice
        let exited = DispatchSemaphore(value: 0)
        compiler.terminationHandler = { _ in exited.signal() }
        try compiler.run()
        let finished = exited.wait(timeout: .now() + Self.compilerWait) == .success
        if !finished {
            kill(compiler.processIdentifier, SIGKILL)
            XCTAssertEqual(exited.wait(timeout: .now() + Self.terminationWait), .success, "fixture compiler did not terminate")
        }
        guard finished, compiler.terminationStatus == 0 else {
            throw NSError(domain: "RunningExecutableIdentityTests", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "fixture compiler failed or exceeded its bounded wait"])
        }
        return executable
    }

    // WO-730@v2: fixture state is explicit rather than shared between replacement scenarios.
    private struct ExecutableFixture {
        let root: URL
        let sourceExecutable: URL
        let executable: URL
        let invoked: URL
        let child: IdentityChild
        let original: ExecutableFileIdentity
    }

    // WO-730@v2: device-mismatch and error controls inject evidence, never a fabricated OS process.
    private struct InjectedIdentityReader: RunningExecutableIdentityReading {
        var running: RunningExecutableIdentityResult
        var current = ExecutableFileIdentity(inode: 10, device: 1)
        var failure: POSIXErrorCode?

        // WO-730@v2: the comparison consumes exactly the observation supplied by the test.
        func runningIdentity(pid: Int32) -> RunningExecutableIdentityResult { running }

        // WO-730@v2: a synthetic absolute invocation path avoids host PATH or config reads.
        func invocationPath(pid: Int32) -> String? { "/fixture/probe" }

        // WO-730@v2: errno distinguishes a missing invocation from an unobservable one.
        func fileIdentity(at path: String) throws -> ExecutableFileIdentity {
            if let failure { throw POSIXError(failure) }
            return current
        }
    }

    // WO-730@v2: direct spawning controls argv[0] and keeps stdin open without shell parsing or child helpers.
    private final class IdentityChild {
        let pid: Int32
        private let input: Int32
        private let output: Int32
        private var stopped = false
        // WO-730@v2: the caller's PATH is temporarily controlled only around posix_spawnp and restored before returning.
        private static let pathLock = NSLock()

        // WO-730@v2: all setup failures close descriptors; successful children are owned by the test teardown.
        init(executable: String, argvZero: String, searchPath: String? = nil) throws {
            var descriptors: [Int32] = [-1, -1]
            guard pipe(&descriptors) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            var retainInput = false
            defer {
                close(descriptors[0])
                if !retainInput { close(descriptors[1]) }
            }
            var outputDescriptors: [Int32] = [-1, -1]
            guard pipe(&outputDescriptors) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            defer {
                close(outputDescriptors[1])
                if !retainInput { close(outputDescriptors[0]) }
            }
            // WO-730@v2: queue the probe before spawning while the parent's read end guarantees no child-pipe SIGPIPE.
            let probe = Array("ready\n".utf8)
            let written = probe.withUnsafeBytes { write(descriptors[1], $0.baseAddress, $0.count) }
            guard written == probe.count else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            #if os(Linux)
            var actions = posix_spawn_file_actions_t()
            #else
            var actions: posix_spawn_file_actions_t?
            #endif
            try Self.check(posix_spawn_file_actions_init(&actions))
            defer { posix_spawn_file_actions_destroy(&actions) }
            try Self.check(posix_spawn_file_actions_adddup2(&actions, descriptors[0], STDIN_FILENO))
            if descriptors[0] != STDIN_FILENO { try Self.check(posix_spawn_file_actions_addclose(&actions, descriptors[0])) }
            try Self.check(posix_spawn_file_actions_addclose(&actions, descriptors[1]))
            try Self.check(posix_spawn_file_actions_adddup2(&actions, outputDescriptors[1], STDOUT_FILENO))
            try Self.check(posix_spawn_file_actions_addclose(&actions, outputDescriptors[0]))
            if outputDescriptors[1] != STDOUT_FILENO {
                try Self.check(posix_spawn_file_actions_addclose(&actions, outputDescriptors[1]))
            }
            try Self.check(posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0))
            guard let argument = strdup(argvZero) else { throw POSIXError(.ENOMEM) }
            defer { free(argument) }
            var arguments: [UnsafeMutablePointer<CChar>?] = [argument, nil]
            var environment: [UnsafeMutablePointer<CChar>?] = [nil]
            var child: Int32 = 0
            // WO-730@v2: posix_spawnp searches the caller's PATH; the child's environment alone cannot control it.
            let result = Self.withSearchPath(searchPath) {
                arguments.withUnsafeMutableBufferPointer { argv in
                    environment.withUnsafeMutableBufferPointer { env in
                        guard let argv = argv.baseAddress, let env = env.baseAddress else { return EINVAL }
                        return executable.withCString {
                            if searchPath != nil { return posix_spawnp(&child, $0, &actions, nil, argv, env) }
                            return posix_spawn(&child, $0, &actions, nil, argv, env)
                        }
                    }
                }
            }
            try Self.check(result)
            pid = child
            input = descriptors[1]
            output = outputDescriptors[0]
            retainInput = true
        }

        // WO-730@v2: serializing the short PATH override keeps the real launch lookup local to this fixture.
        private static func withSearchPath(_ path: String?, operation: () -> Int32) -> Int32 {
            guard let path else { return operation() }
            pathLock.lock()
            defer { pathLock.unlock() }
            let previous = getenv("PATH").map { String(cString: $0) }
            guard setenv("PATH", path, 1) == 0 else { return errno }
            defer {
                if let previous {
                    XCTAssertEqual(setenv("PATH", previous, 1), 0, "unable to restore fixture PATH")
                } else {
                    XCTAssertEqual(unsetenv("PATH"), 0, "unable to restore fixture PATH")
                }
            }
            return operation()
        }

        // WO-730@v2: the echo proves startup finished before removing files the dynamic loader may still need.
        func waitForReadiness() -> Bool {
            let deadline = DispatchTime.now().uptimeNanoseconds + RunningExecutableIdentityTests.waitNanoseconds
            var collected: [UInt8] = []
            let expected = Array("ready\n".utf8)
            while DispatchTime.now().uptimeNanoseconds < deadline {
                var descriptor = pollfd(fd: output, events: Int16(POLLIN), revents: 0)
                let remaining = deadline - min(deadline, DispatchTime.now().uptimeNanoseconds)
                let timeout = Int32(max(1, remaining / 1_000_000))
                let available = poll(&descriptor, 1, timeout)
                if available < 0 && errno == EINTR { continue }
                guard available > 0 else { return false }
                var bytes = [UInt8](repeating: 0, count: expected.count)
                let count = read(output, &bytes, bytes.count)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { return false }
                collected.append(contentsOf: bytes.prefix(count))
                if collected.count >= expected.count { return collected == expected }
            }
            return false
        }

        // WO-730@v2: no regression can leave a child running indefinitely or hang the test suite during teardown.
        func stop() -> Bool {
            guard !stopped else { return true }
            stopped = true
            close(input)
            close(output)
            kill(pid, SIGTERM)
            if reapWithinDeadline() { return true }
            kill(pid, SIGKILL)
            return reapWithinDeadline()
        }

        // WO-730@v2: EINTR is retried without turning a bounded wait into a blocking waitpid.
        private func reapWithinDeadline() -> Bool {
            let deadline = DispatchTime.now().uptimeNanoseconds + RunningExecutableIdentityTests.waitNanoseconds
            while DispatchTime.now().uptimeNanoseconds < deadline {
                var status: Int32 = 0
                let result = waitpid(pid, &status, WNOHANG)
                if result == pid || (result < 0 && errno == ECHILD) { return true }
                if result < 0 && errno != EINTR { return false }
                usleep(RunningExecutableIdentityTests.pollMicroseconds)
            }
            return false
        }

        // WO-730@v2: spawn APIs return their errno directly rather than setting the process errno.
        private static func check(_ result: Int32) throws {
            if result != 0 { throw POSIXError(POSIXErrorCode(rawValue: result) ?? .EIO) }
        }
    }
}

// WO-730@v2: expected OS identities use the same normalized inode and device pair as production observations.
private extension ExecutableFileIdentity {
    var observation: RunningExecutableIdentityResult { .identified(inode: inode, device: device) }
}
