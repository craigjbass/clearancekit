//
//  FileAuthTypes.swift
//  opfilter
//

import Foundation

// MARK: - FileOperation

enum FileOperation: String, CaseIterable {
    case open     = "open"
    case rename   = "rename"
    case unlink   = "unlink"
    case link     = "link"
    case create   = "create"
    case truncate = "truncate"
    case copyfile      = "copyfile"
    case readdir       = "readdir"
    case exchangedata  = "exchangedata"
    case clone         = "clone"
}

// MARK: - MovedEntryKind

enum MovedEntryKind {
    case directory
    case noDirectory

    init(fileModes: [mode_t]) {
        self = fileModes.contains(where: Self.isDirectoryMode) ? .directory : .noDirectory
    }

    private static func isDirectoryMode(_ mode: mode_t) -> Bool {
        mode & S_IFMT == S_IFDIR
    }
}

// MARK: - FileAuthEvent

struct FileAuthEvent: Sendable {
    let correlationID: UUID
    let operation: FileOperation
    let accessKind: AccessKind
    let path: String
    let secondaryPath: String?
    let movedEntryKind: MovedEntryKind
    let processIdentity: ProcessIdentity
    let responsibleIdentity: ProcessIdentity
    let processID: pid_t
    let parentPID: pid_t
    let parentPIDVersion: UInt32
    let processPath: String
    let teamID: String
    let signingID: String
    let uid: uid_t
    let gid: gid_t
    let ttyPath: String?
    let deadline: UInt64
    let respond: @Sendable (_ allowed: Bool, _ cache: Bool) -> Void
}

extension FileAuthEvent {
    var reach: OperationReach {
        switch operation {
        case .rename, .clone, .copyfile:
            return movedEntryReach
        case .open, .unlink, .link, .create, .truncate, .readdir, .exchangedata:
            return .singlePath
        }
    }

    // Defence in depth: ESMessage.h says AUTH_RENAME, AUTH_CLONE and AUTH_COPYFILE
    // are not cached today. A subtree allow depends on the path names, so it is
    // never marked cacheable in case ES changes or a new subtree operation is added.
    var cachesAllowResponse: Bool {
        switch reach {
        case .singlePath: return true
        case .subtree: return false
        }
    }

    // A clone or copyfile reads its source and writes only its destination.
    // A rename removes its source and writes its destination. A link adds a
    // second name for its source, so a write through the new name changes the
    // source. An exchangedata writes both files.
    var bundleWritePaths: [String] {
        guard accessKind == .write else { return [] }
        switch operation {
        case .clone, .copyfile:
            return [secondaryPath].compactMap { $0 }
        case .rename, .link, .exchangedata:
            return [path, secondaryPath].compactMap { $0 }
        case .open, .unlink, .create, .truncate, .readdir:
            return [path]
        }
    }

    private var movedEntryReach: OperationReach {
        switch movedEntryKind {
        case .directory: return .subtree
        case .noDirectory: return .singlePath
        }
    }
}

// MARK: - MachTime

enum MachTime {
    /// How far before the ES deadline we stop waiting, in nanoseconds.
    static let safetyMarginNanoseconds: UInt64 = 100_000_000 // 100 ms

    /// Timebase ratio, computed once for the process lifetime.
    private static let timebase: mach_timebase_info_data_t = {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        return info
    }()

    /// Mach-unit equivalent of `safetyMarginNanoseconds`.
    static let safetyMarginMachUnits: UInt64 = {
        safetyMarginNanoseconds * UInt64(timebase.denom) / UInt64(timebase.numer)
    }()

    /// Time the kernel can take to complete an operation after its AUTH response.
    static let operationSettleNanoseconds: UInt64 = 1_000_000_000 // 1 s

    /// Mach-unit equivalent of `operationSettleNanoseconds`.
    static let operationSettleMachUnits: UInt64 = {
        operationSettleNanoseconds * UInt64(timebase.denom) / UInt64(timebase.numer)
    }()

    static func cutoff(for deadline: UInt64) -> UInt64 {
        guard deadline >= safetyMarginMachUnits else { return 0 }
        return deadline - safetyMarginMachUnits
    }

    static func nanoseconds(from start: UInt64, to end: UInt64) -> UInt64 {
        guard end >= start else { return 0 }
        return (end - start) * UInt64(timebase.numer) / UInt64(timebase.denom)
    }

    static func millisecondsToDeadline(_ deadline: UInt64) -> Int64 {
        let now = mach_absolute_time()
        guard deadline > now else { return 0 }
        let ticks = deadline - now
        let nanos = ticks * UInt64(timebase.numer) / UInt64(timebase.denom)
        return Int64(nanos / 1_000_000)
    }
}

// MARK: - WeakBox

final class WeakBox<T: AnyObject>: @unchecked Sendable {
    weak var value: T?
}
