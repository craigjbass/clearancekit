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
    private(set) var mismatches: [CELShadowMismatch] = []
    private(set) var pendingCount = 0
    private var pending: [CELShadowMismatch] = []
    private var heldDuringBegin: [CELShadowMismatch] = []
    private var isAwaitingReply = false

    mutating func beginRequested() {
        isAwaitingReply = true
        heldDuringBegin = []
    }

    mutating func abandonBegin() {
        isAwaitingReply = false
        heldDuringBegin = []
    }

    mutating func receivePush(_ mismatch: CELShadowMismatch) {
        guard isAwaitingReply else {
            pending.append(mismatch)
            pendingCount = pending.count
            return
        }
        heldDuringBegin.append(mismatch)
    }

    mutating func receiveReply(_ replyMismatches: [CELShadowMismatch]) {
        let knownKeys = Set(replyMismatches.map(Key.init))
        let lateMismatches = heldDuringBegin.filter { !knownKeys.contains(Key($0)) }
        mismatches = RetainedHistory.keepingNewest(
            replyMismatches + lateMismatches,
            ordered: .oldestFirst,
            limit: RetainedHistory.maximumCELShadowMismatches
        )
        pending = []
        pendingCount = 0
        abandonBegin()
    }

    /// Returns true when the list changed.
    mutating func flush() -> Bool {
        guard !pending.isEmpty else { return false }
        mismatches = RetainedHistory.keepingNewest(
            mismatches + pending,
            ordered: .oldestFirst,
            limit: RetainedHistory.maximumCELShadowMismatches
        )
        pending = []
        pendingCount = 0
        return true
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
