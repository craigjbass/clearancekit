//
//  ActiveJailedProcessesStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("ActiveJailedProcessesStore")
@MainActor
struct ActiveJailedProcessesStoreTests {

    @MainActor
    private final class FakeReads {
        var streamReply: Result<[RunningProcessInfo], ServiceReadError> = .success([])
        var fetchReply: Result<[RunningProcessInfo], ServiceReadError> = .success([])
        private(set) var streamCalls = 0
        private(set) var fetchCalls = 0
        var duringStreamRead: () -> Void = {}

        func makeStore() -> ActiveJailedProcessesStore {
            ActiveJailedProcessesStore(
                beginStream: { () throws(ServiceReadError) -> [RunningProcessInfo] in
                    self.streamCalls += 1
                    self.duringStreamRead()
                    return try self.streamReply.get()
                },
                fetch: { () throws(ServiceReadError) -> [RunningProcessInfo] in
                    self.fetchCalls += 1
                    return try self.fetchReply.get()
                }
            )
        }
    }

    private func makeProcess(pid: Int32) -> RunningProcessInfo {
        RunningProcessInfo(
            pid: pid,
            pidVersion: 1,
            parentPID: 1,
            parentPIDVersion: 1,
            path: "/bin/sleep",
            teamID: "apple",
            signingID: "com.apple.sleep",
            uid: 501,
            gid: 20,
            lifecycle: .running
        )
    }

    @Test("starts in the loading state")
    func startsLoading() {
        let store = FakeReads().makeStore()

        #expect(store.state == .loading)
    }

    @Test("a stream load shows the processes from the stream reply and does not fetch")
    func streamLoadShowsStreamReply() async {
        let reads = FakeReads()
        let process = makeProcess(pid: 42)
        reads.streamReply = .success([process])
        let store = reads.makeStore()

        await store.load(from: .stream)

        #expect(store.state == .loaded([process]))
        #expect(reads.fetchCalls == 0)
    }

    @Test("a fetch load shows the fetched processes and does not begin the stream")
    func fetchLoadShowsFetchedProcesses() async {
        let reads = FakeReads()
        let process = makeProcess(pid: 7)
        reads.fetchReply = .success([process])
        let store = reads.makeStore()

        await store.load(from: .fetch)

        #expect(store.state == .loaded([process]))
        #expect(reads.streamCalls == 0)
    }

    @Test("a failed load shows the failure")
    func failedLoadShowsFailure() async {
        let reads = FakeReads()
        reads.streamReply = .failure(.transportFailure)
        let store = reads.makeStore()

        await store.load(from: .stream)

        #expect(store.state == .failed(.transportFailure))
    }

    @Test("a push replaces the list")
    func pushReplacesList() async {
        let reads = FakeReads()
        reads.streamReply = .success([makeProcess(pid: 1)])
        let store = reads.makeStore()
        await store.load(from: .stream)
        let pushed = makeProcess(pid: 2)

        store.receivedPush([pushed])

        #expect(store.state == .loaded([pushed]))
    }

    @Test("a push that arrives during the stream read is not replaced by the older read reply")
    func pushDuringStreamReadIsKept() async {
        let reads = FakeReads()
        reads.streamReply = .success([makeProcess(pid: 1)])
        let store = reads.makeStore()
        let pushed = makeProcess(pid: 2)
        reads.duringStreamRead = { store.receivedPush([pushed]) }

        await store.load(from: .stream)

        #expect(store.state == .loaded([pushed]))
    }

    @Test("a lost connection shows the not-connected failure")
    func lostConnectionShowsNotConnected() async {
        let reads = FakeReads()
        reads.streamReply = .success([makeProcess(pid: 1)])
        let store = reads.makeStore()
        await store.load(from: .stream)

        store.connectionLost()

        #expect(store.state == .failed(.notConnected))
    }

    @Test("reload uses the source of the last load")
    func reloadUsesLastSource() async {
        let reads = FakeReads()
        let store = reads.makeStore()
        await store.load(from: .stream)

        await store.reload()

        #expect(reads.streamCalls == 2)
        #expect(reads.fetchCalls == 0)
    }

    @Test("reload before any load fetches")
    func reloadBeforeLoadFetches() async {
        let reads = FakeReads()
        let store = reads.makeStore()

        await store.reload()

        #expect(reads.fetchCalls == 1)
        #expect(reads.streamCalls == 0)
    }
}

@Suite("ActiveJailedProcessSource")
struct ActiveJailedProcessSourceTests {

    @Test("the same build uses the stream")
    func sameBuildUsesStream() {
        #expect(ActiveJailedProcessSource(serviceBuild: "abc123", appBuild: "abc123") == .stream)
    }

    @Test("a build with local changes matches the same commit")
    func localChangesMarkerIsIgnored() {
        #expect(ActiveJailedProcessSource(serviceBuild: "abc123+", appBuild: "abc123") == .stream)
    }

    @Test("a different build uses the fetch")
    func differentBuildUsesFetch() {
        #expect(ActiveJailedProcessSource(serviceBuild: "def456", appBuild: "abc123") == .fetch)
    }

    @Test("an unknown service build uses the fetch")
    func unknownServiceBuildUsesFetch() {
        #expect(ActiveJailedProcessSource(serviceBuild: "", appBuild: "") == .fetch)
    }
}
