//
//  CELRuleStreamSession.swift
//  clearancekit
//
//  Decides when the app sends beginCELRuleStream. The session sends it one time
//  per connection, and only after opfilter is known to have the same build as
//  the app (ADR-A11). The subscription ends when the connection closes.
//

import Foundation

@MainActor
final class CELRuleStreamSession {
    private let sendBegin: @MainActor () -> Void
    private var isSubscribed = false

    init(sendBegin: @escaping @MainActor () -> Void) {
        self.sendBegin = sendBegin
    }

    func connectionStarted() {
        isSubscribed = false
    }

    /// The begin request did not reach opfilter, so the next same-build
    /// report subscribes again.
    func beginFailed() {
        isSubscribed = false
    }

    func serviceBuildReported(_ compatibility: ServiceBuildCompatibility) {
        guard compatibility == .sameBuild, !isSubscribed else { return }
        isSubscribed = true
        sendBegin()
    }
}

/// Orders the begin reply against the pushes. opfilter subscribes the client
/// and reads the reply state in one step on its server queue, so every push
/// is newer than the reply. A reply that arrives after a push, or that belongs
/// to an older begin, is stale.
struct CELRuleListStateGate {
    enum Outcome: Equatable {
        case apply
        case ignoreStale
    }

    private enum Phase {
        case notSubscribed
        case awaitingReply
        case subscribed
    }

    private var phase = Phase.notSubscribed
    private var generation = 0

    /// Returns the generation that the matching reply must carry.
    mutating func beginRequested() -> Int {
        generation += 1
        phase = .awaitingReply
        return generation
    }

    mutating func connectionReset() {
        generation += 1
        phase = .notSubscribed
    }

    mutating func receiveReply(generation replyGeneration: Int) -> Outcome {
        guard replyGeneration == generation, phase == .awaitingReply else { return .ignoreStale }
        phase = .subscribed
        return .apply
    }

    mutating func receivePush() -> Outcome {
        guard phase != .notSubscribed else { return .ignoreStale }
        phase = .subscribed
        return .apply
    }
}

/// Why the app does not have the CEL rule lists. Every consumer shows this
/// reason, never an empty list (AR-34).
enum CELRuleListUnavailability: Equatable {
    /// No configured state from opfilter since the connection started.
    case awaitingFirstState
    /// opfilter is not confirmed as the same build as the app.
    case serviceBuildNotConfirmed
}

enum CELRuleListAvailability: Equatable {
    case received
    case unavailable(CELRuleListUnavailability)

    init(readiness: CELRuleListReadiness) {
        switch readiness {
        case .configured: self = .received
        case .serviceNotConfigured: self = .unavailable(.awaitingFirstState)
        }
    }
}
