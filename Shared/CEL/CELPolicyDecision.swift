import Foundation

enum CELCheckedProcess: Equatable, Sendable {
    case itself
    case responsible(CELProcessFacts)
    case unknownResponsible
}

struct CELRuleVerdict: Equatable, Sendable {
    let decision: CELDecision
    let rule: CELRuleIdentity
    let checkedProcess: CELCheckedProcess
    let sessionDuration: TimeInterval
    let additionalSessions: [AuthorizationSessionRequirement]
}

enum CELPolicyDecision: Equatable, Sendable {
    case noRuleApplies
    case decided(CELRuleVerdict)
    case failed(CELError, rule: CELRuleIdentity)
}

enum CELPolicyDecisionSummary: Equatable, Sendable {
    case noRuleApplies
    case decided(CELDecision, ruleID: UUID)
    case failed(ruleID: UUID)
}

extension CELPolicyDecision {
    var summary: CELPolicyDecisionSummary {
        switch self {
        case .noRuleApplies: return .noRuleApplies
        case .decided(let verdict): return .decided(verdict.decision, ruleID: verdict.rule.id)
        case .failed(_, let rule): return .failed(ruleID: rule.id)
        }
    }

    // Every Touch ID session the operation needs, the same as
    // PolicyDecision.authorizationSessions. Empty when the decision does not
    // need Touch ID.
    var authorizationSessions: [AuthorizationSessionRequirement] {
        guard case .decided(let verdict) = self, case .requireAuthorization = verdict.decision else { return [] }
        return [AuthorizationSessionRequirement(rulePrefix: verdict.rule.appliesPath, sessionDuration: verdict.sessionDuration)] + verdict.additionalSessions
    }

    // Mirrors moreRestrictiveDecision: failed and deny win, then
    // requireAuthorization; otherwise the left decision is kept, so
    // noRuleApplies and allow keep whichever comes first.
    func moreRestrictive(than other: CELPolicyDecision) -> CELPolicyDecision {
        if isDenial { return self }
        if other.isDenial { return other }
        if requiresAuthorization { return requiringSessions(of: other) }
        if other.requiresAuthorization { return other }
        return self
    }

    // One Touch ID approval must not cover a rule that it does not name, so a
    // combined decision keeps the sessions of both decisions, as
    // requiringSessions(of:) does for PolicyDecision.
    private func requiringSessions(of other: CELPolicyDecision) -> CELPolicyDecision {
        guard case .decided(let verdict) = self, case .requireAuthorization = verdict.decision else { return self }
        let known = authorizationSessions
        let added = other.authorizationSessions.filter { requirement in
            !known.contains { $0.rulePrefix == requirement.rulePrefix }
        }
        return .decided(verdict.adding(added))
    }

    private var isDenial: Bool {
        switch self {
        case .failed: return true
        case .decided(let verdict): return verdict.decision == .deny
        case .noRuleApplies: return false
        }
    }

    private var requiresAuthorization: Bool {
        switch self {
        case .decided(let verdict): return verdict.decision == .requireAuthorization
        case .noRuleApplies, .failed: return false
        }
    }
}

private extension CELRuleVerdict {
    func adding(_ sessions: [AuthorizationSessionRequirement]) -> CELRuleVerdict {
        CELRuleVerdict(
            decision: decision,
            rule: rule,
            checkedProcess: checkedProcess,
            sessionDuration: sessionDuration,
            additionalSessions: additionalSessions + sessions
        )
    }
}
