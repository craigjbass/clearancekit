import Foundation
import Testing

@Suite("Enforced policy")
struct EnforcedPolicyTests {
    private func definition(_ appliesPath: String, evaluation: String = "DENY") -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: appliesPath,
            appliesCondition: nil,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    private func deciding(managedRules: [FAARule] = [], userRules: [FAARule] = [], userCELRules: [CELRuleDefinition] = []) -> CELDecidingPolicy {
        CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: managedRules.map(FAARuleTranslator.definition(for:)),
            userRules: userRules.map(FAARuleTranslator.definition(for:)) + userCELRules
        ))
    }

    @Test("the mute patterns are the applies paths of the CEL rules")
    func mutePatternsAreCELAppliesPaths() {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let policy = EnforcedPolicy(deciding(userRules: [rule], userCELRules: [definition("/cel-only")]))

        #expect(policy.mutePatterns == ["/protected", "/cel-only"])
    }

    @Test("the policy with no rules has no mute patterns and the built-in policy mutes the built-in paths")
    func namedPoliciesHaveTheirMutePatterns() {
        #expect(EnforcedPolicy.noRules.mutePatterns == [])
        #expect(EnforcedPolicy.builtinRulesOnly.mutePatterns == ["/Library/Application Support/clearancekit", "/etc/pam.d"])
    }

    @Test("a CEL-only rule is named for a dropped event on its path")
    func celOnlyRuleIsNamed() {
        let celOnly = definition("/cel-only")
        let policy = EnforcedPolicy(deciding(userCELRules: [celOnly]))

        let classification = policy.classify(path: "/cel-only/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .processLevelOnly(DroppedEventRule(id: celOnly.id, name: "/cel-only", source: .user)))
    }

    @Test("a translated managed rule that reads ancestors names its path and source for a dropped event")
    func translatedManagedRuleIsNamed() {
        let rule = FAARule(protectedPathPrefix: "/protected", source: .mdm, allowedAncestorProcessPaths: ["/usr/bin/parent"])
        let policy = EnforcedPolicy(deciding(managedRules: [rule]))

        let classification = policy.classify(path: "/protected/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .ancestryRequired(DroppedEventRule(id: rule.id, name: "/protected", source: .mdm)))
    }

    @Test("a path outside every rule needs no rule")
    func pathOutsideEveryRuleNeedsNoRule() {
        let policy = EnforcedPolicy(deciding(userRules: [FAARule(protectedPathPrefix: "/protected")]))

        #expect(policy.classify(path: "/elsewhere/file", secondaryPath: nil, reach: .singlePath) == .noRuleApplies)
    }

    // The classifications are pinned as literals: the count of each kind and a
    // SHA-256 digest of every classification. The literals were recorded on
    // the commit that removed classifyPaths (#207), from the CEL classification
    // that the earlier comparison test had shown to equal classifyPaths for
    // every scenario.
    private static func line(_ classification: EnforcedClassification, rules: [CELRule]) -> String {
        switch classification {
        case .noRuleApplies:
            return "noRuleApplies"
        case .processLevelOnly(let rule):
            return "processLevelOnly \(ruleName(rule, rules: rules))"
        case .ancestryRequired(let rule):
            return "ancestryRequired \(ruleName(rule, rules: rules))"
        }
    }

    private static func ruleName(_ rule: DroppedEventRule, rules: [CELRule]) -> String {
        let index = rules.firstIndex { $0.id == rule.id }
        return "\(index.map(String.init) ?? "none"):\(rule.name):\(rule.source.rawValue)"
    }

    private static func kind(of classification: EnforcedClassification) -> String {
        switch classification {
        case .noRuleApplies: return "noRuleApplies"
        case .processLevelOnly: return "processLevelOnly"
        case .ancestryRequired: return "ancestryRequired"
        }
    }

    private static func scenarioClassifications() -> [EnforcedClassification] {
        let policy = EnforcedPolicy(FAARuleTranslationDecisionTests.deciding)
        return FAARuleTranslationDecisionTests.scenarios.map { scenario in
            policy.classify(path: scenario.path, secondaryPath: scenario.secondaryPath, reach: scenario.reach)
        }
    }

    @Test("the scenarios give the pinned count of each classification kind")
    func scenarioClassificationKindsArePinned() {
        var counts: [String: Int] = [:]
        for classification in Self.scenarioClassifications() {
            counts[Self.kind(of: classification), default: 0] += 1
        }

        #expect(counts == Self.pinnedClassificationKindCounts)
    }

    @Test("the scenarios give the pinned classification and rule")
    func scenarioClassificationsArePinned() {
        let rules = FAARuleTranslationDecisionTests.deciding.policy.rules
        let lines = Self.scenarioClassifications().map { Self.line($0, rules: rules) }

        #expect(FAARuleTranslationDecisionTests.digest(of: lines) == Self.pinnedClassificationDigest)
    }

    private static let pinnedClassificationKindCounts = ["noRuleApplies": 12_480, "processLevelOnly": 76_960, "ancestryRequired": 22_880]
    private static let pinnedClassificationDigest = "ad071b35d336bc7a849cf7d92a5dbd4d5473bc8ab336a0db1a5b8224c918f909"
}
