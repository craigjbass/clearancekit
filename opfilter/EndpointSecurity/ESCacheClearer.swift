//
//  ESCacheClearer.swift
//  opfilter
//
//  Clears the ES cache of the file-access client. A clear that fails turns
//  off cached allows until a later clear succeeds, and schedules one retry.
//  The retry delay doubles on each failed retry, up to a maximum, and goes
//  back to the first delay after a clear succeeds.
//

import Foundation
import EndpointSecurity
import os

enum CacheClearHealthChange: Equatable {
    case startedFailing(es_clear_cache_result_t)
    case recovered
}

private enum CacheClearRetryState {
    case notScheduled
    case scheduled
}

private struct CacheClearerState {
    var retry: CacheClearRetryState = .notScheduled
    var nextRetryDelaySeconds: Int = ESCacheClearer.initialRetryDelaySeconds
    var lastOutcome: CacheClearOutcome = .succeeded
}

private enum RetryDecision {
    case none
    case schedule(DispatchTimeInterval)
}

private struct ClearResultEffects {
    let healthChange: CacheClearHealthChange?
    let retryDecision: RetryDecision
}

final class ESCacheClearer: @unchecked Sendable {
    static let initialRetryDelaySeconds = 1
    static let maximumRetryDelaySeconds = 60
    private static let retryDelayGrowthFactor = 2

    private let policyGeneration: PolicyGeneration
    private let clearCache: @Sendable () -> es_clear_cache_result_t
    private let scheduleRetry: @Sendable (DispatchTimeInterval, @escaping @Sendable () -> Void) -> Void
    private let reportHealthChange: @Sendable (CacheClearHealthChange) -> Void
    private let state = OSAllocatedUnfairLock(initialState: CacheClearerState())

    init(
        policyGeneration: PolicyGeneration,
        clear: @escaping @Sendable () -> es_clear_cache_result_t,
        scheduleRetry: @escaping @Sendable (DispatchTimeInterval, @escaping @Sendable () -> Void) -> Void,
        reportHealthChange: @escaping @Sendable (CacheClearHealthChange) -> Void
    ) {
        self.policyGeneration = policyGeneration
        self.clearCache = clear
        self.scheduleRetry = scheduleRetry
        self.reportHealthChange = reportHealthChange
    }

    func clear() {
        let ticket = policyGeneration.beginCacheClear()
        let result = clearCache()
        let outcome: CacheClearOutcome = result == ES_CLEAR_CACHE_RESULT_SUCCESS ? .succeeded : .failed
        policyGeneration.finishCacheClear(ticket, outcome: outcome)
        let effects = state.withLock { Self.record(result, outcome: outcome, in: &$0) }
        if let healthChange = effects.healthChange {
            reportHealthChange(healthChange)
        }
        switch effects.retryDecision {
        case .none: return
        case .schedule(let delay): scheduleRetry(delay) { [weak self] in self?.retry() }
        }
    }

    private static func record(_ result: es_clear_cache_result_t, outcome: CacheClearOutcome, in current: inout CacheClearerState) -> ClearResultEffects {
        let healthChange = healthChange(from: current.lastOutcome, to: outcome, result: result)
        current.lastOutcome = outcome
        switch outcome {
        case .succeeded:
            current.nextRetryDelaySeconds = initialRetryDelaySeconds
            return ClearResultEffects(healthChange: healthChange, retryDecision: .none)
        case .failed:
            return ClearResultEffects(healthChange: healthChange, retryDecision: scheduleRetryUnlessScheduled(in: &current))
        }
    }

    private static func healthChange(from previous: CacheClearOutcome, to outcome: CacheClearOutcome, result: es_clear_cache_result_t) -> CacheClearHealthChange? {
        switch (previous, outcome) {
        case (.succeeded, .failed): return .startedFailing(result)
        case (.failed, .succeeded): return .recovered
        case (.succeeded, .succeeded), (.failed, .failed): return nil
        }
    }

    private static func scheduleRetryUnlessScheduled(in current: inout CacheClearerState) -> RetryDecision {
        switch current.retry {
        case .scheduled:
            return .none
        case .notScheduled:
            current.retry = .scheduled
            let delaySeconds = current.nextRetryDelaySeconds
            current.nextRetryDelaySeconds = min(delaySeconds * retryDelayGrowthFactor, maximumRetryDelaySeconds)
            return .schedule(.seconds(delaySeconds))
        }
    }

    private func retry() {
        state.withLock { $0.retry = .notScheduled }
        switch policyGeneration.cacheClearHealth() {
        case .healthy: return
        case .clearNotSucceeded: clear()
        }
    }
}
