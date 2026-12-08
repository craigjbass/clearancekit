import Foundation
import Testing

@Suite("CEL deciding equivalence")
struct CELDecidingEquivalenceTests {
    private static let maximumReportedMismatches = 20

    private struct ComparedDecision: Equatable, CustomStringConvertible {
        let kind: String
        let ruleID: UUID?
        let ruleName: String?
        let ruleSource: RuleSource?
        let checkedProcess: CheckedProcess
        let sessions: [AuthorizationSessionRequirement]

        init(_ decision: PolicyDecision) {
            switch decision {
            case .allowed(let ruleID, let ruleName, let ruleSource, _, _):
                self.init(kind: "allowed", ruleID: ruleID, ruleName: ruleName, ruleSource: ruleSource, decision: decision)
            case .denied(let ruleID, let ruleName, let ruleSource, _, _):
                self.init(kind: "denied", ruleID: ruleID, ruleName: ruleName, ruleSource: ruleSource, decision: decision)
            case .requiresAuthorization(let ruleID, let ruleName, let ruleSource, _, _, _, _):
                self.init(kind: "requiresAuthorization", ruleID: ruleID, ruleName: ruleName, ruleSource: ruleSource, decision: decision)
            case .noRuleApplies:
                self.init(kind: "noRuleApplies", ruleID: nil, ruleName: nil, ruleSource: nil, decision: decision)
            case .globallyAllowed, .jailAllowed, .jailDenied:
                self.init(kind: "other: \(decision.reason)", ruleID: nil, ruleName: nil, ruleSource: nil, decision: decision)
            }
        }

        private init(kind: String, ruleID: UUID?, ruleName: String?, ruleSource: RuleSource?, decision: PolicyDecision) {
            self.kind = kind
            self.ruleID = ruleID
            self.ruleName = ruleName
            self.ruleSource = ruleSource
            self.checkedProcess = decision.checkedProcess
            self.sessions = decision.authorizationSessions
        }

        var description: String {
            "\(kind) rule \(ruleID?.uuidString ?? "none") \(ruleName ?? "none") \(ruleSource.map(\.rawValue) ?? "none") checked \(checkedProcess) sessions \(sessions.map { "\($0.rulePrefix) \($0.sessionDuration)" })"
        }
    }

    @Test("with FAARules only, the mapped CEL decision equals checkFAAPolicy for every scenario")
    func mappedCELDecisionEqualsCheckFAAPolicy() {
        let userRules = FAARuleTranslationEquivalenceTests.handBuiltRules
        let deciding = CELDecidingPolicy(CELPolicySources(
            builtinRules: faaPolicy,
            managedRules: [],
            managedCELRules: [],
            userRules: userRules,
            userCELRules: []
        ))
        var mismatches: [String] = []
        var observedKinds: Set<String> = []

        for scenario in FAARuleTranslationEquivalenceTests.scenarios {
            let current = checkFAAPolicy(
                rules: faaPolicy + userRules,
                path: scenario.path,
                secondaryPath: scenario.secondaryPath,
                reach: scenario.reach,
                subject: scenario.subject,
                accessKind: scenario.accessKind
            )
            let expected = ComparedDecision(current)
            let actual = ComparedDecision(CELPolicyDecisionMapping.policyDecision(deciding.policy.decide(FAARuleTranslationEquivalenceTests.request(for: scenario))))
            observedKinds.insert(expected.kind)
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(deciding.compileFailures == [])
        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
        #expect(observedKinds == ["allowed", "denied", "requiresAuthorization", "noRuleApplies"])
    }

    @Test("the decision with a cache scope equals the decision without one for every scenario")
    func decisionWithCacheScopeEqualsDecisionWithout() {
        let deciding = CELDecidingPolicy(CELPolicySources(
            builtinRules: faaPolicy,
            managedRules: [],
            managedCELRules: [],
            userRules: FAARuleTranslationEquivalenceTests.handBuiltRules,
            userCELRules: []
        ))
        var mismatches: [String] = []

        for scenario in FAARuleTranslationEquivalenceTests.scenarios {
            let request = FAARuleTranslationEquivalenceTests.request(for: scenario)
            let withoutScope = deciding.policy.decide(request)
            let withScope = deciding.policy.decide(request, cacheScope: .requestedAndOtherAccess).decision
            guard withScope != withoutScope else { continue }
            mismatches.append("\(scenario): expected \(withoutScope), got \(withScope)")
        }

        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
    }
}
