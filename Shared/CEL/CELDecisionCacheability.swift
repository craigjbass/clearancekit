enum CELAllowCacheScope: Equatable, Sendable {
    case notCached
    case requestedAccess
    case requestedAndOtherAccess
}

enum CELDecisionCacheability: Equatable, Sendable {
    case cacheable
    case notCacheable
}

struct CELPolicyEvaluation: Equatable, Sendable {
    let decision: CELPolicyDecision
    let inputVolatility: CELInputVolatility
}

struct CELCacheableDecision: Equatable, Sendable {
    let decision: CELPolicyDecision
    let cacheability: CELDecisionCacheability
}

extension CELPolicyEvaluation {
    // A cached allow skips the rules on the next hit, so only an allow that
    // reads no input that can change for the same executable and file qualifies.
    var isCacheCandidate: Bool {
        guard inputVolatility == .stableOnly else { return false }
        switch decision {
        case .noRuleApplies: return true
        case .decided(let verdict): return verdict.decision == .allow
        case .failed: return false
        }
    }
}
