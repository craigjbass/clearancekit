//
//  ProcessListLoaderTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("ProcessListLoader")
@MainActor
struct ProcessListLoaderTests {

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
        let loader = ProcessListLoader()

        #expect(loader.state == .loading)
    }

    @Test("shows the fetched processes after a successful read")
    func showsFetchedProcesses() async {
        let process = makeProcess(pid: 42)
        let loader = ProcessListLoader()

        await loader.load { [process] }

        #expect(loader.state == .loaded([process]))
    }

    @Test("shows an empty list as loaded, not as a failure")
    func showsEmptyListAsLoaded() async {
        let loader = ProcessListLoader()

        await loader.load { [] }

        #expect(loader.state == .loaded([]))
    }

    @Test("shows the failure when the read fails because there is no connection")
    func showsNotConnectedFailure() async {
        let loader = ProcessListLoader()

        await loader.load { () async throws(ServiceReadError) -> [RunningProcessInfo] in
            throw .notConnected
        }

        #expect(loader.state == .failed(.notConnected))
    }

    @Test("shows the failure when the XPC transport fails")
    func showsTransportFailure() async {
        let loader = ProcessListLoader()

        await loader.load { () async throws(ServiceReadError) -> [RunningProcessInfo] in
            throw .transportFailure
        }

        #expect(loader.state == .failed(.transportFailure))
    }

    @Test("a successful reload replaces an earlier failure")
    func reloadReplacesFailure() async {
        let process = makeProcess(pid: 7)
        let source = FakeProcessListSource(outcomes: [.failure(.notConnected), .success([process])])
        let loader = ProcessListLoader()
        let fetch: ProcessListLoader.Fetch = { () async throws(ServiceReadError) -> [RunningProcessInfo] in
            try source.next()
        }

        await loader.load(using: fetch)
        await loader.load(using: fetch)

        #expect(loader.state == .loaded([process]))
    }

    @MainActor
    private final class FakeProcessListSource {
        private var outcomes: [Result<[RunningProcessInfo], ServiceReadError>]

        init(outcomes: [Result<[RunningProcessInfo], ServiceReadError>]) {
            self.outcomes = outcomes
        }

        func next() throws(ServiceReadError) -> [RunningProcessInfo] {
            try outcomes.removeFirst().get()
        }
    }
}
