//
//  ResumeOnceGuardTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("ResumeOnceGuard")
struct ResumeOnceGuardTests {
    @Test("runs the body on the first call only")
    func runsBodyOnFirstCallOnly() {
        let resumeOnce = ResumeOnceGuard()
        var bodies: [String] = []

        resumeOnce.runOnce { bodies.append("reply") }
        resumeOnce.runOnce { bodies.append("error handler") }

        #expect(bodies == ["reply"])
    }

    @Test("runs exactly one body when many threads call at the same time")
    func runsOneBodyAcrossThreads() {
        let resumeOnce = ResumeOnceGuard()
        let runCount = OSAllocatedUnfairLock(initialState: 0)

        DispatchQueue.concurrentPerform(iterations: 1_000) { _ in
            resumeOnce.runOnce { runCount.withLock { $0 += 1 } }
        }

        #expect(runCount.withLock { $0 } == 1)
    }
}
