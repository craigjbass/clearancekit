import Foundation
import Testing

@Suite("File auth event allow cache scope")
struct FileAuthEventAllowCacheScopeTests {
    private func event(operation: FileOperation) -> FileAuthEvent {
        FileAuthEvent(
            correlationID: UUID(),
            operation: operation,
            accessKind: .read,
            path: "/p/file",
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: ProcessIdentity(pid: 100, pidVersion: 1),
            responsibleIdentity: ProcessIdentity(pid: 100, pidVersion: 1),
            processID: 100,
            parentPID: 1,
            parentPIDVersion: 0,
            processPath: "/usr/bin/test",
            teamID: "",
            signingID: "",
            uid: 501,
            gid: 20,
            ttyPath: nil,
            deadline: 0,
            respond: { _, _ in }
        )
    }

    private func expectedScope(of operation: FileOperation) -> CELAllowCacheScope {
        switch operation {
        case .open: return .requestedAndOtherAccess
        case .readdir: return .requestedAccess
        case .rename, .unlink, .link, .create, .truncate, .copyfile, .exchangedata, .clone: return .notCached
        }
    }

    @Test("open and readdir allow caching, every other operation does not")
    func openAndReaddirAllowCaching() {
        #expect(event(operation: .open).allowCacheScope == .requestedAndOtherAccess)
        #expect(event(operation: .readdir).allowCacheScope == .requestedAccess)
        for operation in FileOperation.allCases {
            #expect(event(operation: operation).allowCacheScope == expectedScope(of: operation), "\(operation)")
        }
    }
}
