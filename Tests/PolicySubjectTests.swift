//
//  PolicySubjectTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("Policy subject lazy lookups")
struct PolicySubjectTests {
    private static let process = ProcessFacts(processPath: "/usr/bin/test", teamID: "", signingID: "")
    private static let responsible = ProcessFacts(processPath: "/Applications/Example.app/Contents/MacOS/Example", teamID: "EXAMPLETEAM", signingID: "com.example.app")
    private static let launcher = AncestorInfo(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd")

    private final class FakeLookupCounter: Sendable {
        private let countStorage = OSAllocatedUnfairLock(initialState: 0)

        var count: Int {
            countStorage.withLock { $0 }
        }

        func record() {
            countStorage.withLock { $0 += 1 }
        }
    }

    @Test("a subject that no reader asks runs no lookup")
    func unreadSubjectRunsNoLookup() {
        let counter = FakeLookupCounter()

        _ = PolicySubject(
            process: Self.process,
            ancestors: { counter.record(); return [Self.launcher] },
            responsibleProcess: { counter.record(); return .known(Self.responsible) },
            responsibleAncestors: { counter.record(); return [Self.launcher] }
        )

        #expect(counter.count == 0)
    }

    @Test("each lookup runs one time for two reads and gives the same value")
    func eachLookupRunsOneTime() {
        let ancestorsCounter = FakeLookupCounter()
        let responsibleCounter = FakeLookupCounter()
        let responsibleAncestorsCounter = FakeLookupCounter()
        let subject = PolicySubject(
            process: Self.process,
            ancestors: { ancestorsCounter.record(); return [Self.launcher] },
            responsibleProcess: { responsibleCounter.record(); return .known(Self.responsible) },
            responsibleAncestors: { responsibleAncestorsCounter.record(); return [Self.launcher] }
        )

        let firstReads = (subject.loadAncestors(), subject.loadResponsibleProcess(), subject.loadResponsibleAncestors())
        let secondReads = (subject.loadAncestors(), subject.loadResponsibleProcess(), subject.loadResponsibleAncestors())

        #expect(firstReads.0 == [Self.launcher])
        #expect(secondReads.0 == [Self.launcher])
        #expect(firstReads.1 == .known(Self.responsible))
        #expect(secondReads.1 == .known(Self.responsible))
        #expect(firstReads.2 == [Self.launcher])
        #expect(secondReads.2 == [Self.launcher])
        #expect(ancestorsCounter.count == 1)
        #expect(responsibleCounter.count == 1)
        #expect(responsibleAncestorsCounter.count == 1)
    }
}
