import Foundation
import Testing

@Suite("Enforced policy")
struct EnforcedPolicyTests {
    private static let maximumReportedMismatches = 20

    private struct ComparedClassification: Equatable, CustomStringConvertible {
        let kind: String
        let ruleID: UUID?

        init(_ classification: PathRuleClassification) {
            switch classification {
            case .noRuleApplies:
                kind = "noRuleApplies"
                ruleID = nil
            case .processLevelOnly(let matchingRule):
                kind = "processLevelOnly"
                ruleID = matchingRule.id
            case .ancestryRequired(let matchingRule):
                kind = "ancestryRequired"
                ruleID = matchingRule.id
            }
        }

        init(_ classification: CELPathClassification) {
            switch classification {
            case .noRuleApplies:
                kind = "noRuleApplies"
                ruleID = nil
            case .processLevelOnly(let identity):
                kind = "processLevelOnly"
                ruleID = identity.id
            case .ancestryRequired(let identity):
                kind = "ancestryRequired"
                ruleID = identity.id
            }
        }

        var description: String {
            "\(kind) rule \(ruleID?.uuidString ?? "none")"
        }
    }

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

    private func deciding(userRules: [FAARule] = [], userCELRules: [CELRuleDefinition] = []) -> CELDecidingPolicy {
        CELDecidingPolicy(CELPolicySources(builtinRules: [], managedRules: [], userRules: userRules.map(FAARuleTranslator.definition(for:)) + userCELRules))
    }

    @Test("doesNotDecide gives the current engine with the legacy FAARules")
    func doesNotDecideGivesCurrentEngine() {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let decidingPolicy = deciding(userRules: [rule], userCELRules: [definition("/cel-only")])

        let policy = EnforcedPolicy.make(decidingPolicy, legacyRules: [rule], setting: .doesNotDecide)

        guard case .currentEngine(let rules) = policy else {
            Issue.record("expected the current engine, got \(policy)")
            return
        }
        #expect(rules == [rule])
        #expect(policy.rules == [rule])
    }

    @Test("decides gives the CEL policy with the legacy FAARules for the shadow evaluator")
    func decidesGivesCELPolicy() {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let decidingPolicy = deciding(userRules: [rule], userCELRules: [definition("/cel-only")])

        let policy = EnforcedPolicy.make(decidingPolicy, legacyRules: [rule], setting: .decides)

        guard case .cel(let enforced, _) = policy else {
            Issue.record("expected the CEL policy, got \(policy)")
            return
        }
        #expect(enforced.policy.rules.map(\.id) == decidingPolicy.policy.rules.map(\.id))
        #expect(policy.rules == [rule])
    }

    @Test("make with decides gives the CEL policy, with doesNotDecide the FAARules of the same build")
    func makeFollowsTheEngineFlagForOneBuild() {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let decidingPolicy = deciding(userRules: [rule], userCELRules: [definition("/cel-only")])

        let flagOn = EnforcedPolicy.make(decidingPolicy, legacyRules: [rule], setting: CELEngineSetting(celEngineDecides: true))
        let flagOff = EnforcedPolicy.make(decidingPolicy, legacyRules: [rule], setting: CELEngineSetting(celEngineDecides: false))

        guard case .cel(let enforced, _) = flagOn else {
            Issue.record("expected the CEL policy, got \(flagOn)")
            return
        }
        guard case .currentEngine(let rules) = flagOff else {
            Issue.record("expected the current engine, got \(flagOff)")
            return
        }
        #expect(enforced.policy.rules.map(\.id) == decidingPolicy.policy.rules.map(\.id))
        #expect(rules == [rule])
    }

    @Test("mute patterns include CEL applies paths only when CEL decides")
    func mutePatternsIncludeCELAppliesPathsOnlyWhenCELDecides() {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let decidingPolicy = deciding(userRules: [rule], userCELRules: [definition("/cel-only")])

        #expect(EnforcedPolicy.make(decidingPolicy, legacyRules: [rule], setting: .decides).mutePatterns == ["/protected", "/cel-only"])
        #expect(EnforcedPolicy.make(decidingPolicy, legacyRules: [rule], setting: .doesNotDecide).mutePatterns == ["/protected"])
    }

    @Test("the CEL engine names a CEL-only rule for a CEL-only path and the current engine names none")
    func celEngineNamesCELOnlyRule() {
        let celOnly = definition("/cel-only")
        let decidingPolicy = deciding(userCELRules: [celOnly])
        let expectedRule = DroppedEventRule(id: celOnly.id, name: "/cel-only", source: .user)

        let celClassification = EnforcedPolicy.make(decidingPolicy, legacyRules: [], setting: .decides)
            .classify(path: "/cel-only/file", secondaryPath: nil, reach: .singlePath)
        let currentClassification = EnforcedPolicy.make(decidingPolicy, legacyRules: [], setting: .doesNotDecide)
            .classify(path: "/cel-only/file", secondaryPath: nil, reach: .singlePath)

        #expect(celClassification == .processLevelOnly(expectedRule))
        #expect(currentClassification == .noRuleApplies)
    }

    @Test("the current engine names the FAARule path for a dropped event")
    func currentEngineNamesFAARule() {
        let rule = FAARule(protectedPathPrefix: "/protected", source: .mdm, allowedAncestorProcessPaths: ["/usr/bin/parent"])
        let policy = EnforcedPolicy.currentEngine([rule])

        let classification = policy.classify(path: "/protected/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .ancestryRequired(DroppedEventRule(id: rule.id, name: "/protected", source: .mdm)))
    }

    @Test("with FAARules only, CEL classification gives the same ancestry case and rule ID as classifyPaths for every scenario")
    func celClassificationEqualsClassifyPaths() {
        let rules = faaPolicy + FAARuleTranslationEquivalenceTests.handBuiltRules
        let decidingPolicy = CELDecidingPolicy(CELPolicySources(builtinRules: builtinCELRules, managedRules: [], userRules: FAARuleTranslationEquivalenceTests.handBuiltRules.map(FAARuleTranslator.definition(for:))))
        var mismatches: [String] = []
        var observedKinds: Set<String> = []

        for scenario in FAARuleTranslationEquivalenceTests.scenarios {
            let expected = ComparedClassification(classifyPaths(scenario.path, secondaryPath: scenario.secondaryPath, reach: scenario.reach, rules: rules))
            let actual = ComparedClassification(decidingPolicy.classify(path: scenario.path, secondaryPath: scenario.secondaryPath, reach: scenario.reach))
            observedKinds.insert(expected.kind)
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
        #expect(observedKinds == ["noRuleApplies", "processLevelOnly", "ancestryRequired"])
    }
}
