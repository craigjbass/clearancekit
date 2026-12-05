//
//  PolicyGeneration.swift
//  opfilter
//

import Foundation
import os

struct PolicySnapshot: Equatable {
    fileprivate let generation: UInt64
}

final class PolicyGeneration: @unchecked Sendable {
    private let counter = OSAllocatedUnfairLock(initialState: UInt64(0))

    func snapshot() -> PolicySnapshot {
        PolicySnapshot(generation: counter.withLock { $0 })
    }

    func advance() {
        counter.withLock { $0 += 1 }
    }

    // The response is sent while the lock is held. A policy change advances the
    // counter before it calls es_clear_cache, so a cacheable allow is either
    // sent before that clear or sees the new generation and is not cached
    // (GHSA-rcr3-g82g-pj64).
    func respondAllow(to event: FileAuthEvent, cacheable: Bool, decidedAt snapshot: PolicySnapshot) {
        respondAllow(cacheable: cacheable, decidedAt: snapshot) { event.respond(true, $0) }
    }

    /// Calls `respond` with the cache flag to send, while the lock is held.
    func respondAllow(cacheable: Bool, decidedAt snapshot: PolicySnapshot, respond: (_ cacheable: Bool) -> Void) {
        counter.withLock { currentGeneration in
            respond(cacheable && currentGeneration == snapshot.generation)
        }
    }
}
