//
//  BundleCodesignCacheTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("BundleCodesignCache")
struct BundleCodesignCacheTests {
    private let clock = FakeClock()

    private final class FakeBundleFileSystem {
        let executablesByBundle: [String: [String]]
        let teamIDByExecutable: [String: String]
        private(set) var readPaths: [String] = []

        init(executablesByBundle: [String: [String]], teamIDByExecutable: [String: String]) {
            self.executablesByBundle = executablesByBundle
            self.teamIDByExecutable = teamIDByExecutable
        }

        func executables(inBundle bundlePath: String) -> [String] {
            executablesByBundle[bundlePath] ?? []
        }

        func teamID(atExecutable executablePath: String) -> String? {
            readPaths.append(executablePath)
            return teamIDByExecutable[executablePath]
        }
    }

    private static let appBundle = "/fake/App.app"
    private static let appExecutable = "/fake/App.app/Contents/MacOS/App"
    private static let otherBundle = "/fake/Other.app"
    private static let otherExecutable = "/fake/Other.app/Contents/MacOS/Other"

    private func makeFileSystem(
        executablesByBundle: [String: [String]] = [appBundle: [appExecutable]],
        teamIDByExecutable: [String: String] = [appExecutable: "TEAM123"]
    ) -> FakeBundleFileSystem {
        FakeBundleFileSystem(executablesByBundle: executablesByBundle, teamIDByExecutable: teamIDByExecutable)
    }

    private func makeCache(ttl: TimeInterval = 60, fileSystem: FakeBundleFileSystem) -> BundleCodesignCache {
        BundleCodesignCache(
            ttl: ttl,
            currentTime: clock.read,
            executableEnumerator: fileSystem.executables(inBundle:),
            signatureReader: fileSystem.teamID(atExecutable:)
        )
    }

    private func makeTwoBundleFileSystem() -> FakeBundleFileSystem {
        makeFileSystem(
            executablesByBundle: [Self.appBundle: [Self.appExecutable], Self.otherBundle: [Self.otherExecutable]],
            teamIDByExecutable: [Self.appExecutable: "TEAM123", Self.otherExecutable: "OTHERTEAM"]
        )
    }

    @Test("cache miss reads from reader")
    func cacheMissReadsFromReader() {
        let fileSystem = makeFileSystem()
        let cache = makeCache(fileSystem: fileSystem)
        let result = cache.signatures(forBundlePath: Self.appBundle)
        #expect(result?.teamID == "TEAM123")
        #expect(fileSystem.readPaths == [Self.appExecutable])
    }

    @Test("second call within TTL uses cache (reader not called again)")
    func cacheHitSkipsReader() {
        let fileSystem = makeFileSystem()
        let cache = makeCache(fileSystem: fileSystem)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        let second = cache.signatures(forBundlePath: Self.appBundle)
        #expect(second?.teamID == "TEAM123")
        #expect(fileSystem.readPaths == [Self.appExecutable])
    }

    @Test("call after TTL expiry re-reads")
    func ttlExpiryTriggersReRead() {
        let fileSystem = makeFileSystem()
        let cache = makeCache(ttl: 60, fileSystem: fileSystem)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        clock.now = clock.now.addingTimeInterval(60)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        #expect(fileSystem.readPaths == [Self.appExecutable, Self.appExecutable])
    }

    @Test("call one second before TTL expiry uses cache")
    func callBeforeTTLExpiryUsesCache() {
        let fileSystem = makeFileSystem()
        let cache = makeCache(ttl: 60, fileSystem: fileSystem)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        clock.now = clock.now.addingTimeInterval(59)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        #expect(fileSystem.readPaths == [Self.appExecutable])
    }

    @Test("invalidate forces re-read on next call")
    func invalidateForcesReRead() {
        let fileSystem = makeFileSystem()
        let cache = makeCache(fileSystem: fileSystem)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        cache.invalidate(bundlePath: Self.appBundle)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        #expect(fileSystem.readPaths == [Self.appExecutable, Self.appExecutable])
    }

    @Test("two bundles each get the team ID of their own executable")
    func twoBundlesGetTheirOwnTeamIDs() {
        let cache = makeCache(fileSystem: makeTwoBundleFileSystem())
        let app = cache.signatures(forBundlePath: Self.appBundle)
        let other = cache.signatures(forBundlePath: Self.otherBundle)
        #expect(app?.teamID == "TEAM123")
        #expect(other?.teamID == "OTHERTEAM")
    }

    @Test("a cached bundle does not answer for a different bundle path")
    func cachedBundleDoesNotAnswerForDifferentPath() {
        let fileSystem = makeTwoBundleFileSystem()
        let cache = makeCache(fileSystem: fileSystem)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        let other = cache.signatures(forBundlePath: Self.otherBundle)
        #expect(other?.teamID == "OTHERTEAM")
        #expect(fileSystem.readPaths == [Self.appExecutable, Self.otherExecutable])
    }

    @Test("invalidate evicts only the named bundle")
    func invalidateEvictsOnlyNamedBundle() {
        let fileSystem = makeTwoBundleFileSystem()
        let cache = makeCache(fileSystem: fileSystem)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        _ = cache.signatures(forBundlePath: Self.otherBundle)
        cache.invalidate(bundlePath: Self.appBundle)
        _ = cache.signatures(forBundlePath: Self.appBundle)
        _ = cache.signatures(forBundlePath: Self.otherBundle)
        #expect(fileSystem.readPaths == [Self.appExecutable, Self.otherExecutable, Self.appExecutable])
    }

    @Test("unsigned bundle (reader returns nil for all executables) returns nil")
    func unsignedBundleReturnsNil() {
        let cache = makeCache(fileSystem: makeFileSystem(teamIDByExecutable: [:]))
        #expect(cache.signatures(forBundlePath: Self.appBundle) == nil)
    }

    @Test("multiple executables: team ID taken from first signed executable")
    func multipleExecutablesUsesFirst() {
        let helper = "/fake/App.app/Contents/XPCServices/Helper.xpc/Contents/MacOS/Helper"
        let fileSystem = makeFileSystem(
            executablesByBundle: [Self.appBundle: [Self.appExecutable, helper]],
            teamIDByExecutable: [Self.appExecutable: "TEAM123", helper: "HELPERTEAM"]
        )
        let result = makeCache(fileSystem: fileSystem).signatures(forBundlePath: Self.appBundle)
        #expect(result?.teamID == "TEAM123")
    }

    @Test("first unsigned executable skipped; team ID taken from first signed one")
    func skipsUnsignedExecutables() {
        let unsigned = "/fake/App.app/Contents/MacOS/Unsigned"
        let fileSystem = makeFileSystem(
            executablesByBundle: [Self.appBundle: [unsigned, Self.appExecutable]],
            teamIDByExecutable: [Self.appExecutable: "TEAM123"]
        )
        let result = makeCache(fileSystem: fileSystem).signatures(forBundlePath: Self.appBundle)
        #expect(result?.teamID == "TEAM123")
        #expect(fileSystem.readPaths == [unsigned, Self.appExecutable])
    }
}

private final class FakeClock {
    var now = Date(timeIntervalSince1970: 1_000_000)

    func read() -> Date { now }
}
