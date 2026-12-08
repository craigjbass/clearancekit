//
//  PolicyGeneration.swift
//  opfilter
//

import Foundation
import os

struct PolicySnapshot: Equatable {
    fileprivate let generation: UInt64
}

struct CacheClearTicket: Equatable {
    fileprivate let sequence: UInt64
}

enum CacheClearOutcome {
    case succeeded
    case failed
}

enum CacheClearHealth {
    case healthy
    case clearNotSucceeded
}

private struct PolicyGenerationState {
    var generation: UInt64 = 0
    var lastRequestedClear: UInt64 = 0
    var lastSucceededClear: UInt64 = 0

    var cacheClearHealth: CacheClearHealth {
        lastSucceededClear == lastRequestedClear ? .healthy : .clearNotSucceeded
    }
}

final class PolicyGeneration: @unchecked Sendable {
    private let state = OSAllocatedUnfairLock(initialState: PolicyGenerationState())

    func snapshot() -> PolicySnapshot {
        PolicySnapshot(generation: state.withLock { $0.generation })
    }

    func advance() {
        state.withLock { $0.generation += 1 }
    }

    func beginCacheClear() -> CacheClearTicket {
        state.withLock { current in
            current.generation += 1
            current.lastRequestedClear += 1
            return CacheClearTicket(sequence: current.lastRequestedClear)
        }
    }

    func finishCacheClear(_ ticket: CacheClearTicket, outcome: CacheClearOutcome) {
        switch outcome {
        case .succeeded:
            // A clear that starts later also removes every entry that an earlier
            // clear had to remove, so a success covers every ticket up to its own.
            // An older success does not cover a newer clear that is not finished.
            state.withLock { $0.lastSucceededClear = max($0.lastSucceededClear, ticket.sequence) }
        case .failed:
            return
        }
    }

    func cacheClearHealth() -> CacheClearHealth {
        state.withLock { $0.cacheClearHealth }
    }

    // The response is sent while the lock is held. A policy change advances the
    // counter before it calls es_clear_cache, so a cacheable allow is either
    // sent before that clear or sees the new generation and is not cached
    // (GHSA-rcr3-g82g-pj64). A cache clear that has not succeeded can leave
    // allows from an older policy in the cache, so no allow is cached until a
    // later clear succeeds.
    @discardableResult
    func respondAllow(to event: FileAuthEvent, cacheable: Bool, decidedAt snapshot: PolicySnapshot) -> Bool {
        respondAllow(cacheable: cacheable, decidedAt: snapshot) { event.respond(true, $0) }
    }

    /// Calls `respond` with the cache flag to send, while the lock is held, and returns that flag.
    @discardableResult
    func respondAllow(cacheable: Bool, decidedAt snapshot: PolicySnapshot, respond: (_ cacheable: Bool) -> Void) -> Bool {
        state.withLock { current in
            let sentCacheable = cacheable && current.generation == snapshot.generation && current.cacheClearHealth == .healthy
            respond(sentCacheable)
            return sentCacheable
        }
    }
}
