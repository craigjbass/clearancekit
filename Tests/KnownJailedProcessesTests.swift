//
//  KnownJailedProcessesTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("KnownJailedProcesses")
struct KnownJailedProcessesTests {

    private func makeProcess(pid: pid_t) -> RunningProcessInfo {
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

    @Test("records the active processes")
    func recordsActiveProcesses() {
        var known = KnownJailedProcesses(maximumInactiveProcesses: 2)

        known.record(active: [makeProcess(pid: 10), makeProcess(pid: 11)])

        #expect(Set(known.processes.map(\.pid)) == [10, 11])
        #expect(known.activePIDs == [10, 11])
        #expect(known.hasInactiveProcesses == false)
    }

    @Test("keeps a process that stops being active as inactive")
    func keepsInactiveProcess() {
        var known = KnownJailedProcesses(maximumInactiveProcesses: 2)

        known.record(active: [makeProcess(pid: 10)])
        known.record(active: [])

        #expect(known.processes.map(\.pid) == [10])
        #expect(known.activePIDs.isEmpty)
        #expect(known.hasInactiveProcesses)
    }

    @Test("removes the oldest inactive process when there are too many")
    func removesOldestInactiveProcess() {
        var known = KnownJailedProcesses(maximumInactiveProcesses: 2)

        known.record(active: [makeProcess(pid: 10)])
        known.record(active: [makeProcess(pid: 11)])
        known.record(active: [makeProcess(pid: 12)])
        known.record(active: [makeProcess(pid: 13)])

        #expect(Set(known.processes.map(\.pid)) == [11, 12, 13])
    }

    @Test("a process that becomes active again is no longer counted as inactive")
    func reactivatedProcessIsNotInactive() {
        var known = KnownJailedProcesses(maximumInactiveProcesses: 1)

        known.record(active: [makeProcess(pid: 10)])
        known.record(active: [makeProcess(pid: 11)])
        known.record(active: [makeProcess(pid: 10), makeProcess(pid: 11)])
        known.record(active: [makeProcess(pid: 10)])

        #expect(Set(known.processes.map(\.pid)) == [10, 11])
    }

    @Test("clearing inactive processes keeps only the active ones")
    func clearInactiveKeepsActive() {
        var known = KnownJailedProcesses(maximumInactiveProcesses: 5)

        known.record(active: [makeProcess(pid: 10), makeProcess(pid: 11)])
        known.record(active: [makeProcess(pid: 11)])
        known.clearInactive()

        #expect(known.processes.map(\.pid) == [11])
        #expect(known.hasInactiveProcesses == false)
    }
}
