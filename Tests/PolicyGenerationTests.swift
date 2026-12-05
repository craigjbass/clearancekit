//
//  PolicyGenerationTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("PolicyGeneration")
struct PolicyGenerationTests {
    private func openEvent(respond: @escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent {
        FileAuthEvent(
            correlationID: UUID(),
            operation: .open,
            accessKind: .read,
            path: "/some/file",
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
            respond: respond
        )
    }

    @Test("an allow decided with the current policy keeps its cache flag")
    func unchangedPolicyKeepsCacheFlag() {
        let generation = PolicyGeneration()
        let cached = OSAllocatedUnfairLock(initialState: false)
        let snapshot = generation.snapshot()

        generation.respondAllow(to: openEvent { _, cache in cached.withLock { $0 = cache } }, cacheable: true, decidedAt: snapshot)

        #expect(cached.withLock { $0 } == true)
    }

    @Test("an allow decided before a policy change is not cached")
    func changedPolicyIsNotCached() {
        let generation = PolicyGeneration()
        let cached = OSAllocatedUnfairLock(initialState: true)
        let snapshot = generation.snapshot()
        generation.advance()

        generation.respondAllow(to: openEvent { _, cache in cached.withLock { $0 = cache } }, cacheable: true, decidedAt: snapshot)

        #expect(cached.withLock { $0 } == false)
    }

    @Test("an allow that is not cacheable stays not cached")
    func notCacheableStaysNotCached() {
        let generation = PolicyGeneration()
        let cached = OSAllocatedUnfairLock(initialState: true)

        generation.respondAllow(to: openEvent { _, cache in cached.withLock { $0 = cache } }, cacheable: false, decidedAt: generation.snapshot())

        #expect(cached.withLock { $0 } == false)
    }

    @Test("an allow sent through a respond closure and decided before a policy change is not cached")
    func closureAllowDecidedBeforeChangeIsNotCached() {
        let generation = PolicyGeneration()
        var cachedFlags: [Bool] = []
        let snapshot = generation.snapshot()
        generation.advance()

        generation.respondAllow(cacheable: true, decidedAt: snapshot) { cacheable in cachedFlags.append(cacheable) }

        #expect(cachedFlags == [false])
    }

    @Test("an allow sent through a respond closure with the current policy keeps its cache flag")
    func closureAllowWithCurrentPolicyKeepsCacheFlag() {
        let generation = PolicyGeneration()
        var cachedFlags: [Bool] = []

        generation.respondAllow(cacheable: true, decidedAt: generation.snapshot()) { cacheable in cachedFlags.append(cacheable) }

        #expect(cachedFlags == [true])
    }
}
