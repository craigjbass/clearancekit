//
//  CELShadowMismatchAccumulator.swift
//  clearancekit
//
//  Keeps the mismatch list that the app shows. Pushes wait in a pending list
//  until `flush`, so a burst publishes once. Pushes that arrive between the
//  begin request and its reply are held and merged into the reply, because the
//  reply can already contain some of them.
//

import Foundation

struct CELShadowMismatchAccumulator {
    enum ReplyOutcome: Equatable {
        case applied
        case ignoredStale
    }

    enum FlushOutcome: Equatable {
        case published
        case nothingPending
    }

    private(set) var mismatches: [CELShadowMismatch] = []
    private(set) var pendingCount = 0
    private var pending: [CELShadowMismatch] = []
    private var heldDuringBegin: [CELShadowMismatch] = []
    private var isAwaitingReply = false
    private var generation = 0

    /// Returns the generation that the matching reply must carry.
    mutating func beginRequested() -> Int {
        generation += 1
        isAwaitingReply = true
        heldDuringBegin = []
        return generation
    }

    mutating func abandonBegin() {
        generation += 1
        isAwaitingReply = false
        heldDuringBegin = []
    }

    /// Drops everything that belongs to the old connection.
    mutating func connectionReset() {
        abandonBegin()
        mismatches = []
        pending = []
        pendingCount = 0
    }

    mutating func receivePush(_ mismatch: CELShadowMismatch) {
        guard isAwaitingReply else {
            pending.append(mismatch)
            pendingCount = pending.count
            return
        }
        heldDuringBegin.append(mismatch)
    }

    mutating func receiveReply(_ replyMismatches: [CELShadowMismatch], generation replyGeneration: Int) -> ReplyOutcome {
        guard replyGeneration == generation else { return .ignoredStale }
        let knownKeys = Set(replyMismatches.map(Key.init))
        let lateMismatches = heldDuringBegin.filter { !knownKeys.contains(Key($0)) }
        mismatches = RetainedHistory.keepingNewest(
            replyMismatches + lateMismatches,
            ordered: .oldestFirst,
            limit: RetainedHistory.maximumCELShadowMismatches
        )
        pending = []
        pendingCount = 0
        isAwaitingReply = false
        heldDuringBegin = []
        return .applied
    }

    mutating func flush() -> FlushOutcome {
        guard !pending.isEmpty else { return .nothingPending }
        mismatches = RetainedHistory.keepingNewest(
            mismatches + pending,
            ordered: .oldestFirst,
            limit: RetainedHistory.maximumCELShadowMismatches
        )
        pending = []
        pendingCount = 0
        return .published
    }

    private struct Key: Hashable {
        let correlationID: UUID
        let ruleID: UUID

        init(_ mismatch: CELShadowMismatch) {
            correlationID = mismatch.correlationID
            ruleID = mismatch.ruleID
        }
    }
}
