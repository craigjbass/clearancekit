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

    // ESMessage.h: of the AUTH events opfilter subscribes to, only AUTH_OPEN
    // and AUTH_READDIR support caching. ESClient.h, es_respond_flags_result:
    // ES caches the authorized flags and denies a later cache hit with other
    // flags, so an open allow must hold for the other access kind too.
    var allowCacheScope: CELAllowCacheScope {
        switch operation {
        case .open: return .requestedAndOtherAccess
        case .readdir: return .requestedAccess
        case .rename, .unlink, .link, .create, .truncate, .copyfile, .exchangedata, .clone: return .notCached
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
