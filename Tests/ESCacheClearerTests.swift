//
//  ESCacheClearerTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import EndpointSecurity
import os

@Suite("ESCacheClearer")
struct ESCacheClearerTests {
    private final class FakeClearResults: @unchecked Sendable {
        private let remaining: OSAllocatedUnfairLock<[es_clear_cache_result_t]>
        private let callCount = OSAllocatedUnfairLock(initialState: 0)

        init(_ results: [es_clear_cache_result_t]) {
            remaining = OSAllocatedUnfairLock(initialState: results)
        }

        var clearCount: Int { callCount.withLock { $0 } }

        func next() -> es_clear_cache_result_t {
            callCount.withLock { $0 += 1 }
            return remaining.withLock { results in
                guard !results.isEmpty else {
                    Issue.record("the clearer called es_clear_cache more times than the test expects")
                    return ES_CLEAR_CACHE_RESULT_ERR_INTERNAL
                }
                return results.removeFirst()
            }
        }
    }

    private final class FakeRetryScheduler: @unchecked Sendable {
        private let scheduledWork = OSAllocatedUnfairLock(initialState: [@Sendable () -> Void]())
        private let delays = OSAllocatedUnfairLock(initialState: [DispatchTimeInterval]())

        var scheduledCount: Int { delays.withLock { $0.count } }
        var scheduledDelays: [DispatchTimeInterval] { delays.withLock { $0 } }

        func schedule(after delay: DispatchTimeInterval, _ work: @escaping @Sendable () -> Void) {
            delays.withLock { $0.append(delay) }
            scheduledWork.withLock { $0.append(work) }
        }

        func runScheduledWork() {
            let work = scheduledWork.withLock { pending in
                let all = pending
                pending.removeAll()
                return all
            }
            for item in work { item() }
        }
    }

    private final class FakeHealthChangeLog: @unchecked Sendable {
        private let changes = OSAllocatedUnfairLock(initialState: [CacheClearHealthChange]())

        var reportedChanges: [CacheClearHealthChange] { changes.withLock { $0 } }

        func report(_ change: CacheClearHealthChange) {
            changes.withLock { $0.append(change) }
        }
    }

    private func makeClearer(
        results: FakeClearResults,
        scheduler: FakeRetryScheduler,
        policyGeneration: PolicyGeneration,
        healthChangeLog: FakeHealthChangeLog = FakeHealthChangeLog()
    ) -> ESCacheClearer {
        ESCacheClearer(
            policyGeneration: policyGeneration,
            clear: { results.next() },
            scheduleRetry: { delay, work in scheduler.schedule(after: delay, work) },
            reportHealthChange: { healthChangeLog.report($0) }
        )
    }

    private func cachesAllow(_ generation: PolicyGeneration) -> Bool {
        var cachedFlags: [Bool] = []
        generation.respondAllow(cacheable: true, decidedAt: generation.snapshot()) { cacheable in cachedFlags.append(cacheable) }
        return cachedFlags == [true]
    }

    @Test("a successful clear keeps caching on and schedules no retry")
    func successfulClearKeepsCachingOn() {
        let generation = PolicyGeneration()
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(results: FakeClearResults([ES_CLEAR_CACHE_RESULT_SUCCESS]), scheduler: scheduler, policyGeneration: generation)

        clearer.clear()

        #expect(cachesAllow(generation) == true)
        #expect(scheduler.scheduledCount == 0)
    }

    @Test("a clear makes an allow decided before it not cached")
    func clearMakesEarlierAllowNotCached() {
        let generation = PolicyGeneration()
        let clearer = makeClearer(results: FakeClearResults([ES_CLEAR_CACHE_RESULT_SUCCESS]), scheduler: FakeRetryScheduler(), policyGeneration: generation)
        var cachedFlags: [Bool] = []
        let snapshot = generation.snapshot()

        clearer.clear()
        generation.respondAllow(cacheable: true, decidedAt: snapshot) { cacheable in cachedFlags.append(cacheable) }

        #expect(cachedFlags == [false])
    }

    @Test("a failed clear turns caching off and schedules one retry")
    func failedClearTurnsCachingOffAndSchedulesRetry() {
        let generation = PolicyGeneration()
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(results: FakeClearResults([ES_CLEAR_CACHE_RESULT_ERR_THROTTLE]), scheduler: scheduler, policyGeneration: generation)

        clearer.clear()

        #expect(cachesAllow(generation) == false)
        #expect(scheduler.scheduledCount == 1)
    }

    @Test("a successful retry turns caching on")
    func successfulRetryTurnsCachingOn() {
        let generation = PolicyGeneration()
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(
            results: FakeClearResults([ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_SUCCESS]),
            scheduler: scheduler,
            policyGeneration: generation
        )

        clearer.clear()
        scheduler.runScheduledWork()

        #expect(cachesAllow(generation) == true)
        #expect(scheduler.scheduledCount == 1)
    }

    @Test("a second failure while a retry is scheduled schedules no second retry")
    func secondFailureWhileRetryIsScheduledSchedulesNoSecondRetry() {
        let generation = PolicyGeneration()
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(
            results: FakeClearResults([ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_ERR_INTERNAL]),
            scheduler: scheduler,
            policyGeneration: generation
        )

        clearer.clear()
        clearer.clear()

        #expect(scheduler.scheduledCount == 1)
    }

    @Test("a retry that fails schedules the next retry")
    func failedRetrySchedulesNextRetry() {
        let generation = PolicyGeneration()
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(
            results: FakeClearResults([ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_ERR_THROTTLE]),
            scheduler: scheduler,
            policyGeneration: generation
        )

        clearer.clear()
        scheduler.runScheduledWork()

        #expect(scheduler.scheduledCount == 2)
        #expect(cachesAllow(generation) == false)
    }

    @Test("a retry does not clear again after a later clear succeeded")
    func retryAfterLaterSuccessDoesNotClearAgain() {
        let generation = PolicyGeneration()
        let scheduler = FakeRetryScheduler()
        let results = FakeClearResults([ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_SUCCESS])
        let clearer = makeClearer(results: results, scheduler: scheduler, policyGeneration: generation)

        clearer.clear()
        clearer.clear()
        scheduler.runScheduledWork()

        #expect(results.clearCount == 2)
        #expect(scheduler.scheduledCount == 1)
        #expect(cachesAllow(generation) == true)
    }

    @Test("the retry delay starts at one second, doubles on each failed retry and stays at sixty seconds")
    func retryDelayDoublesUpToCap() {
        let failures = Array(repeating: ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, count: 9)
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(results: FakeClearResults(failures), scheduler: scheduler, policyGeneration: PolicyGeneration())

        clearer.clear()
        for _ in 1..<failures.count { scheduler.runScheduledWork() }

        #expect(scheduler.scheduledDelays == [1, 2, 4, 8, 16, 32, 60, 60, 60].map { DispatchTimeInterval.seconds($0) })
    }

    @Test("a successful clear sets the retry delay back to one second")
    func successfulClearResetsRetryDelay() {
        let scheduler = FakeRetryScheduler()
        let clearer = makeClearer(
            results: FakeClearResults([
                ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_SUCCESS,
                ES_CLEAR_CACHE_RESULT_ERR_THROTTLE,
            ]),
            scheduler: scheduler,
            policyGeneration: PolicyGeneration()
        )

        clearer.clear()
        scheduler.runScheduledWork()
        scheduler.runScheduledWork()
        clearer.clear()

        #expect(scheduler.scheduledDelays == [1, 2, 1].map { DispatchTimeInterval.seconds($0) })
    }

    @Test("clears that keep failing report one change to failing, and a success reports one recovery")
    func healthChangesAreReportedOncePerTransition() {
        let scheduler = FakeRetryScheduler()
        let healthChangeLog = FakeHealthChangeLog()
        let clearer = makeClearer(
            results: FakeClearResults([
                ES_CLEAR_CACHE_RESULT_ERR_THROTTLE, ES_CLEAR_CACHE_RESULT_ERR_INTERNAL, ES_CLEAR_CACHE_RESULT_ERR_THROTTLE,
                ES_CLEAR_CACHE_RESULT_SUCCESS, ES_CLEAR_CACHE_RESULT_SUCCESS,
            ]),
            scheduler: scheduler,
            policyGeneration: PolicyGeneration(),
            healthChangeLog: healthChangeLog
        )

        clearer.clear()
        scheduler.runScheduledWork()
        scheduler.runScheduledWork()
        scheduler.runScheduledWork()
        clearer.clear()

        #expect(healthChangeLog.reportedChanges == [.startedFailing(ES_CLEAR_CACHE_RESULT_ERR_THROTTLE), .recovered])
    }
}
