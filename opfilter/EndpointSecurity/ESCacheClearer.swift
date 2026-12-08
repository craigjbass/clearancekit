//
//  ESCacheClearer.swift
//  opfilter
//
//  Clears the ES cache of the file-access client. A clear that fails turns
//  off cached allows until a later clear succeeds, and schedules one retry.
//

import Foundation
import EndpointSecurity
import os

private enum CacheClearRetryState {
    case notScheduled
    case scheduled
}

final class ESCacheClearer: @unchecked Sendable {
    static let retryDelay: DispatchTimeInterval = .seconds(1)

    private let policyGeneration: PolicyGeneration
    private let clearCache: @Sendable () -> es_clear_cache_result_t
    private let scheduleRetry: @Sendable (@escaping @Sendable () -> Void) -> Void
    private let retryState = OSAllocatedUnfairLock(initialState: CacheClearRetryState.notScheduled)

    init(
        policyGeneration: PolicyGeneration,
        clear: @escaping @Sendable () -> es_clear_cache_result_t,
        scheduleRetry: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void
    ) {
        self.policyGeneration = policyGeneration
        self.clearCache = clear
        self.scheduleRetry = scheduleRetry
    }

    func clear() {
        let ticket = policyGeneration.beginCacheClear()
        let result = clearCache()
        checkCacheClear(result, client: .fileAccess)
        let outcome: CacheClearOutcome = result == ES_CLEAR_CACHE_RESULT_SUCCESS ? .succeeded : .failed
        policyGeneration.finishCacheClear(ticket, outcome: outcome)
        switch outcome {
        case .succeeded: return
        case .failed: scheduleRetryUnlessScheduled()
        }
    }

    private func scheduleRetryUnlessScheduled() {
        let previousState = retryState.withLock { state in
            let previous = state
            state = .scheduled
            return previous
        }
        switch previousState {
        case .scheduled: return
        case .notScheduled: scheduleRetry { [weak self] in self?.retry() }
        }
    }

    private func retry() {
        retryState.withLock { $0 = .notScheduled }
        switch policyGeneration.cacheClearHealth() {
        case .healthy: return
        case .clearNotSucceeded: clear()
        }
    }
}
