import Foundation
import Testing

// The mapped decisions are pinned as literals: the decision count of each kind
// and a SHA-256 digest of every mapped decision. The literals were recorded on
// the commit that removed checkFAAPolicy (#207), from the CEL policy that the
// earlier comparison test had shown to give the decision of checkFAAPolicy for
// every scenario.
@Suite("CEL deciding policy decisions")
struct CELDecidingPolicyDecisionTests {
    private static let maximumReportedMismatches = 20

    private static var deciding: CELDecidingPolicy {
        FAARuleTranslationDecisionTests.deciding
    }

    private static func kind(of decision: PolicyDecision) -> String {
        switch decision {
        case .allowed: return "allowed"
        case .denied: return "denied"
        case .requiresAuthorization: return "requiresAuthorization"
        case .noRuleApplies: return "noRuleApplies"
        case .globallyAllowed, .jailAllowed, .jailDenied: return "other: \(decision.reason)"
        }
    }

    // A rule is named by its path and its source, because the hand-built
    // rules get a new ID on each run.
    private static func line(_ decision: PolicyDecision) -> String {
        let sessions = decision.authorizationSessions.map { "\($0.rulePrefix) \($0.sessionDuration)" }
        return "\(kind(of: decision)) \(decision.policyName) \(decision.policySource.map(\.rawValue) ?? "none") \(decision.checkedProcess) \(sessions)"
    }

    private static func mappedDecisions() -> [PolicyDecision] {
        FAARuleTranslationDecisionTests.scenarios.map { scenario in
            CELPolicyDecisionMapping.policyDecision(deciding.policy.decide(FAARuleTranslationDecisionTests.request(for: scenario)))
        }
    }

    @Test("the mapped decisions give the pinned count of each decision kind")
    func mappedDecisionKindsArePinned() {
        var counts: [String: Int] = [:]
        for decision in Self.mappedDecisions() {
            counts[Self.kind(of: decision), default: 0] += 1
        }

        #expect(counts == Self.pinnedDecisionKindCounts)
    }

    @Test("the mapped decisions give the pinned rules, sources, checked processes and sessions")
    func mappedDecisionsArePinned() {
        let lines = Self.mappedDecisions().map(Self.line)

        #expect(FAARuleTranslationDecisionTests.digest(of: lines) == Self.pinnedDecisionDigest)
    }

    private static let pinnedDecisionKindCounts = ["allowed": 10_293, "denied": 81_555, "requiresAuthorization": 4_867, "noRuleApplies": 15_605]
    private static let pinnedDecisionDigest = "2a2d2650cebdfbe9bd9330c8b9d4eb3691a39d581ac71f01f4a213d57ee6ac2d"

    @Test("the decision with a cache scope equals the decision without one for every scenario")
    func decisionWithCacheScopeEqualsDecisionWithout() {
        var mismatches: [String] = []

        for scenario in FAARuleTranslationDecisionTests.scenarios {
            let request = FAARuleTranslationDecisionTests.request(for: scenario)
            let withoutScope = Self.deciding.policy.decide(request)
            let withScope = Self.deciding.policy.decide(request, cacheScope: .requestedAndOtherAccess).decision
            guard withScope != withoutScope else { continue }
            mismatches.append("\(scenario): expected \(withoutScope), got \(withScope)")
        }

        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
    }
}
