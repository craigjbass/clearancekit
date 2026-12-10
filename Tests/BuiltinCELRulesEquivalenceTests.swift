import Foundation
import Testing

@Suite("Built-in CEL rules equivalence")
struct BuiltinCELRulesEquivalenceTests {
    private static let maximumReportedMismatches = 20

    // The built-in rules have a real title and the translated rules use the
    // path as the title, so the comparison leaves the title out.
    private struct ComparableDecision: Equatable, CustomStringConvertible {
        let summary: CELPolicyDecisionSummary
        let appliesPath: String?
        let checkedProcess: CELCheckedProcess
        let sessions: [AuthorizationSessionRequirement]

        init(_ decision: CELPolicyDecision) {
            summary = decision.summary
            sessions = decision.authorizationSessions
            switch decision {
            case .noRuleApplies:
                appliesPath = nil
                checkedProcess = .itself
            case .decided(let verdict):
                appliesPath = verdict.rule.appliesPath
                checkedProcess = verdict.checkedProcess
            case .failed(_, let rule):
                appliesPath = rule.appliesPath
                checkedProcess = .itself
            }
        }

        var description: String {
            "\(summary) path \(appliesPath ?? "none") checked \(checkedProcess) sessions \(sessions.map { "\($0.rulePrefix) \($0.sessionDuration)" })"
        }
    }

    @Test("the built-in rules keep the IDs of faaPolicy")
    func builtinRulesKeepFAAPolicyIDs() {
        #expect(builtinCELRules.map(\.id) == [
            UUID(uuidString: "5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF")!,
            UUID(uuidString: "A5816D31-EF55-4B7C-AF20-689D7AC3EF1A")!,
        ])
        #expect(builtinCELRules.map(\.id) == faaPolicy.map(\.id))
    }

    @Test("each built-in rule gives the same decision as its translated faaPolicy rule", arguments: faaPolicy.map(\.id))
    func builtinRuleMatchesTranslatedRule(ruleID: UUID) throws {
        let faaRule = try #require(faaPolicy.first { $0.id == ruleID })
        let definition = try #require(builtinCELRules.first { $0.id == faaRule.id })
        let translated = CELPolicy(rules: [try FAARuleTranslator.compile(faaRule).get()])
        let builtin = CELPolicy(rules: [try CELRuleDefinitionCompiler.compile(definition, source: .builtin).get()])
        var mismatches: [String] = []
        var decidedCount = 0

        for scenario in FAARuleTranslationEquivalenceTests.scenarios {
            let request = FAARuleTranslationEquivalenceTests.request(for: scenario)
            let expected = ComparableDecision(translated.decide(request))
            let actual = ComparableDecision(builtin.decide(request))
            if case .decided = expected.summary { decidedCount += 1 }
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(decidedCount > 0)
        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
    }

    @Test("each built-in rule has a title, a description and the path of its faaPolicy rule", arguments: faaPolicy.map(\.id))
    func builtinRuleDescribesItself(ruleID: UUID) throws {
        let faaRule = try #require(faaPolicy.first { $0.id == ruleID })
        let definition = try #require(builtinCELRules.first { $0.id == faaRule.id })

        #expect(definition.appliesPath == faaRule.protectedPathPrefix)
        #expect(definition.title != definition.appliesPath)
        #expect(!definition.ruleDescription.isEmpty)
    }
}
