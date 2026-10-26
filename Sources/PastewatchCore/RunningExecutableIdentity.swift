import Foundation
#if os(Linux)
import Glibc
#else
import Darwin
#endif

// WO-730@v2: normalize vnode identity without inferring freshness from timestamps or paths reported by the OS.
public struct ExecutableFileIdentity: Equatable {
    public let inode: UInt64
    public let device: UInt64

    // WO-730@v2: injected evidence uses the same widths as both platform readers.
    public init(inode: UInt64, device: UInt64) {
        self.inode = inode
        self.device = device
    }
}

// WO-730@v2: an unavailable observation is not evidence that an executable is unchanged.
public enum RunningExecutableIdentityResult: Equatable {
    case identified(inode: UInt64, device: UInt64)
    case cannotVerify(reason: String)
}

// WO-730@v2: process identity, original argv and current path identity remain separately observable evidence.
public protocol RunningExecutableIdentityReading {
    // WO-730@v2: the running vnode is observed independently of any current pathname.
    func runningIdentity(pid: Int32) -> RunningExecutableIdentityResult
    // WO-730@v2: absolute kernel-recorded invocation evidence anchors the path comparison without observer guesses.
    func invocationPath(pid: Int32) -> String?
    // WO-730@v2: stat failures retain errno so a missing invocation differs from an unavailable observation.
    func fileIdentity(at path: String) throws -> ExecutableFileIdentity
}

// WO-730@v2: use kernel-held identity rather than resolving a potentially replaced executable pathname.
public struct SystemRunningExecutableIdentityReader: RunningExecutableIdentityReading {
    // WO-730@v2: a usable Linux argv[0] must fit an absolute filesystem path and include its terminating NUL.
    private static let invocationByteLimit = Int(PATH_MAX) + 1

    // WO-730@v2: the stateless reader retains no process baseline or freshness cache.
    public init() {}

    // WO-730@v2: reserved or vanished PIDs cannot support an observed-stale diagnosis.
    public func runningIdentity(pid: Int32) -> RunningExecutableIdentityResult {
        guard pid > 1 else { return .cannotVerify(reason: "reserved process") }
        #if os(Linux)
        do {
            let identity = try fileIdentity(at: "/proc/\(pid)/exe")
            return .identified(inode: identity.inode, device: identity.device)
        } catch {
            return .cannotVerify(reason: "running executable identity unavailable")
        }
        #else
        return macOSRunningIdentity(pid: pid)
        #endif
    }

    // WO-730@v2: recorded invocation paths must be absolute; the observer's PATH and cwd are irrelevant.
    public func invocationPath(pid: Int32) -> String? {
        guard pid > 1 else { return nil }
        #if os(Linux)
        guard let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: "/proc/\(pid)/cmdline")) else { return nil }
        defer { try? handle.close() }
        guard let bytes = try? handle.read(upToCount: Self.invocationByteLimit),
              let end = bytes.firstIndex(of: 0),
              let path = String(data: bytes[..<end], encoding: .utf8), path.hasPrefix("/") else { return nil }
        return path
        #else
        return macOSInvocationPath(pid: pid)
        #endif
    }

    // WO-730@v2: stat follows both invocation symlinks and the Linux proc executable link without parsing '(deleted)'.
    public func fileIdentity(at path: String) throws -> ExecutableFileIdentity {
        var metadata = stat()
        let result = path.withCString { stat($0, &metadata) }
        guard result == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        #if os(Linux)
        return ExecutableFileIdentity(inode: UInt64(metadata.st_ino), device: UInt64(metadata.st_dev))
        #else
        return ExecutableFileIdentity(inode: UInt64(metadata.st_ino), device: UInt64(UInt32(bitPattern: metadata.st_dev)))
        #endif
    }

    #if !os(Linux)
    // WO-730@v2: XNU's PROC_PIDREGIONPATHINFO2 flavor is absent from the public SDK's proc_info.h.
    private static let regionPathInfo2: Int32 = 22

    // WO-730@v2: a read-only mapping or dyld is not evidence about the process's executable vnode.
    private func macOSRunningIdentity(pid: Int32) -> RunningExecutableIdentityResult {
        guard let dyld = try? fileIdentity(at: "/usr/lib/dyld") else {
            return .cannotVerify(reason: "dynamic loader identity unavailable")
        }
        let bufferSize = Int32(MemoryLayout<proc_regionwithpathinfo>.stride)
        var address: UInt64 = 0
        while true {
            var region = proc_regionwithpathinfo()
            errno = 0
            var received = proc_pidinfo(pid, Self.regionPathInfo2, address, &region, bufferSize)
            if received <= 0 && (errno == EINVAL || errno == ENOTSUP) {
                received = proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, address, &region, bufferSize)
            }
            guard received == bufferSize else { return .cannotVerify(reason: "complete region identity unavailable") }
            let info = region.prp_prinfo
            if let identity = executableRegionIdentity(region, excluding: dyld) {
                return .identified(inode: identity.inode, device: identity.device)
            }
            let (next, overflow) = info.pri_address.addingReportingOverflow(info.pri_size)
            guard !overflow, next > address else { return .cannotVerify(reason: "region address did not advance") }
            address = next
        }
    }

    // WO-730@v2: one candidate filter excludes real non-executable mappings regardless of their address ordering.
    func executableRegionIdentity(_ region: proc_regionwithpathinfo, excluding dyld: ExecutableFileIdentity) -> ExecutableFileIdentity? {
        let info = region.prp_prinfo
        let vnode = region.prp_vip.vip_vi.vi_stat
        let identity = ExecutableFileIdentity(inode: vnode.vst_ino, device: UInt64(vnode.vst_dev))
        let executableProtection = UInt32(VM_PROT_READ | VM_PROT_EXECUTE)
        guard vnode.vst_ino != 0, vnode.vst_mode & UInt16(S_IFMT) == UInt16(S_IFREG),
              info.pri_protection & executableProtection == executableProtection,
              info.pri_flags & UInt32(PROC_REGION_SUBMAP) == 0, identity != dyld else { return nil }
        return identity
    }

    // WO-730@v2: the kernel exec-path prefix preserves the launcher's lookup even when argv[0] is bare.
    private func macOSInvocationPath(pid: Int32) -> String? {
        var capacity: Int32 = 0
        var size = MemoryLayout<Int32>.stride
        var limitQuery: [Int32] = [CTL_KERN, KERN_ARGMAX]
        guard sysctl(&limitQuery, UInt32(limitQuery.count), &capacity, &size, nil, 0) == 0, capacity > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: Int(capacity))
        var query: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        size = bytes.count
        let result = bytes.withUnsafeMutableBytes {
            sysctl(&query, UInt32(query.count), $0.baseAddress, &size, nil, 0)
        }
        let headerSize = MemoryLayout<Int32>.stride
        guard result == 0, size > headerSize, size <= bytes.count,
              bytes.withUnsafeBytes({ $0.loadUnaligned(as: Int32.self) }) > 0,
              let executableEnd = bytes[headerSize..<size].firstIndex(of: 0) else { return nil }
        if let path = String(bytes: bytes[headerSize..<executableEnd], encoding: .utf8), path.hasPrefix("/") {
            return path
        }
        var start = executableEnd + 1
        while start < size && bytes[start] == 0 { start += 1 }
        guard start < size, let end = bytes[start..<size].firstIndex(of: 0),
              let path = String(bytes: bytes[start..<end], encoding: .utf8), path.hasPrefix("/") else { return nil }
        return path
    }
    #endif
}
