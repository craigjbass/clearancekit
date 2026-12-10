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

    // The shared case list has no WebKit process other than WebContent and no
    // responsible opfilter service, so these local cases run every responsible
    // branch of the built-in rules.
    private static let clearancekitService = ProcessFacts(processPath: "/Library/SystemExtensions/opfilter", teamID: clearancekitTeamID, signingID: XPCConstants.serviceName)
    private static let installer = ProcessFacts(processPath: "/usr/sbin/installer", teamID: appleTeamID, signingID: "com.apple.installer")
    private static let stranger = ProcessFacts(processPath: "/tmp/stranger", teamID: "TEAMSTRANG", signingID: "com.example.stranger")
    private static let responsibleProcesses: [ResponsibleProcess] = [.known(clearancekitService), .known(installer), .known(stranger), .unknown]
    private static let paths = ["/Library/Application Support/clearancekit/rules.db", "/etc/pam.d/sudo"]
    private static let accessKinds: [AccessKind] = [.read, .write]

    private static var webKitServiceScenarios: [FAARuleTranslationEquivalenceTests.Scenario] {
        let webKitServices = defaultResponsibleProcessChecks.map { signature in
            ProcessFacts(processPath: "/System/Library/Frameworks/WebKit.framework/\(signature.signingID)", teamID: signature.teamID, signingID: signature.signingID)
        }
        return paths.flatMap { path in
            accessKinds.flatMap { accessKind in
                webKitServices.flatMap { process in
                    responsibleProcesses.map { responsibleProcess in
                        FAARuleTranslationEquivalenceTests.Scenario(
                            path: path,
                            secondaryPath: nil,
                            reach: .singlePath,
                            accessKind: accessKind,
                            process: process,
                            responsibleProcess: responsibleProcess,
                            ancestors: [],
                            responsibleAncestors: []
                        )
                    }
                }
            }
        }
    }

    @Test("each built-in rule gives the same decision as its translated faaPolicy rule for every WebKit service process", arguments: faaPolicy.map(\.id))
    func builtinRuleMatchesTranslatedRuleForWebKitServices(ruleID: UUID) throws {
        let faaRule = try #require(faaPolicy.first { $0.id == ruleID })
        let definition = try #require(builtinCELRules.first { $0.id == faaRule.id })
        let translated = CELPolicy(rules: [try FAARuleTranslator.compile(faaRule).get()])
        let builtin = CELPolicy(rules: [try CELRuleDefinitionCompiler.compile(definition, source: .builtin).get()])
        var mismatches: [String] = []
        var allowCount = 0

        for scenario in Self.webKitServiceScenarios {
            let request = FAARuleTranslationEquivalenceTests.request(for: scenario)
            let expected = ComparableDecision(translated.decide(request))
            let actual = ComparableDecision(builtin.decide(request))
            if case .decided(.allow, _) = expected.summary { allowCount += 1 }
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(allowCount > 0)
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
