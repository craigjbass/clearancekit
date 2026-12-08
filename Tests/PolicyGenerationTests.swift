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

    @Test("respondAllow returns the cache flag that it sent")
    func respondAllowReturnsSentFlag() {
        let generation = PolicyGeneration()
        let snapshot = generation.snapshot()

        let sentBefore = generation.respondAllow(cacheable: true, decidedAt: snapshot) { _ in }
        generation.advance()
        let sentAfter = generation.respondAllow(cacheable: true, decidedAt: snapshot) { _ in }

        #expect(sentBefore == true)
        #expect(sentAfter == false)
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

    private func cachesAllow(_ generation: PolicyGeneration) -> Bool {
        var cachedFlags: [Bool] = []
        generation.respondAllow(cacheable: true, decidedAt: generation.snapshot()) { cacheable in cachedFlags.append(cacheable) }
        return cachedFlags == [true]
    }

    @Test("an allow sent while a cache clear is not finished is not cached")
    func allowDuringUnfinishedClearIsNotCached() {
        let generation = PolicyGeneration()
        _ = generation.beginCacheClear()

        #expect(cachesAllow(generation) == false)
    }

    @Test("an allow after a successful clear is cached")
    func allowAfterSuccessfulClearIsCached() {
        let generation = PolicyGeneration()
        let ticket = generation.beginCacheClear()
        generation.finishCacheClear(ticket, outcome: .succeeded)

        #expect(cachesAllow(generation) == true)
    }

    @Test("an allow after a failed clear is not cached")
    func allowAfterFailedClearIsNotCached() {
        let generation = PolicyGeneration()
        let ticket = generation.beginCacheClear()
        generation.finishCacheClear(ticket, outcome: .failed)

        #expect(cachesAllow(generation) == false)
    }

    @Test("an older clear that succeeds does not turn caching on while a newer clear is not finished")
    func olderSuccessDoesNotTurnCachingOnWhileNewerClearIsNotFinished() {
        let generation = PolicyGeneration()
        let olderTicket = generation.beginCacheClear()
        let newerTicket = generation.beginCacheClear()

        generation.finishCacheClear(olderTicket, outcome: .succeeded)
        #expect(cachesAllow(generation) == false)

        generation.finishCacheClear(newerTicket, outcome: .succeeded)
        #expect(cachesAllow(generation) == true)
    }

    @Test("a newer successful clear turns caching on after an older one failed")
    func newerSuccessTurnsCachingOnAfterOlderFailure() {
        let generation = PolicyGeneration()
        let olderTicket = generation.beginCacheClear()
        let newerTicket = generation.beginCacheClear()

        generation.finishCacheClear(olderTicket, outcome: .failed)
        generation.finishCacheClear(newerTicket, outcome: .succeeded)

        #expect(cachesAllow(generation) == true)
    }

    @Test("an older clear that fails after a newer one succeeded keeps caching on")
    func olderFailureAfterNewerSuccessKeepsCachingOn() {
        let generation = PolicyGeneration()
        let olderTicket = generation.beginCacheClear()
        let newerTicket = generation.beginCacheClear()

        generation.finishCacheClear(newerTicket, outcome: .succeeded)
        generation.finishCacheClear(olderTicket, outcome: .failed)

        #expect(cachesAllow(generation) == true)
    }

    @Test("an allow decided before a cache clear started is not cached")
    func allowDecidedBeforeClearStartedIsNotCached() {
        let generation = PolicyGeneration()
        var cachedFlags: [Bool] = []
        let snapshot = generation.snapshot()
        let ticket = generation.beginCacheClear()
        generation.finishCacheClear(ticket, outcome: .succeeded)

        generation.respondAllow(cacheable: true, decidedAt: snapshot) { cacheable in cachedFlags.append(cacheable) }

        #expect(cachedFlags == [false])
    }

    @Test("the cache clear health shows whether every requested clear succeeded")
    func cacheClearHealthShowsOutstandingClear() {
        let generation = PolicyGeneration()
        #expect(generation.cacheClearHealth() == .healthy)

        let ticket = generation.beginCacheClear()
        #expect(generation.cacheClearHealth() == .clearNotSucceeded)

        generation.finishCacheClear(ticket, outcome: .succeeded)
        #expect(generation.cacheClearHealth() == .healthy)
    }
}
