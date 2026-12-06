import Foundation
import Testing
@testable import clearancekit

@Suite("FAA rule translation equivalence")
struct FAARuleTranslationEquivalenceTests {
    private static let maximumReportedMismatches = 20

    // MARK: Identities

    private static let trusted = ProcessFacts(processPath: "/Applications/Trusted.app/Contents/MacOS/Trusted", teamID: "TEAMTRUST1", signingID: "com.example.trusted")
    private static let teamWildcardMember = ProcessFacts(processPath: "/Applications/Suite.app/Contents/MacOS/Suite", teamID: "TEAMWILD01", signingID: "com.example.suite")
    private static let signingWildcardMember = ProcessFacts(processPath: "/usr/local/bin/anyteam", teamID: "TEAMOTHER1", signingID: "com.example.anyteam")
    private static let authorizedTool = ProcessFacts(processPath: "/usr/local/bin/authorized", teamID: "TEAMAUTH01", signingID: "com.example.authorized")
    private static let pathAllowedTool = ProcessFacts(processPath: "/usr/local/bin/allowed-tool", teamID: "TEAMPATH01", signingID: "com.example.allowed-tool")
    private static let clearancekitService = ProcessFacts(processPath: "/Library/SystemExtensions/opfilter", teamID: clearancekitTeamID, signingID: XPCConstants.serviceName)
    private static let installer = ProcessFacts(processPath: "/usr/sbin/installer", teamID: appleTeamID, signingID: "com.apple.installer")
    private static let stranger = ProcessFacts(processPath: "/tmp/stranger", teamID: "TEAMSTRANG", signingID: "com.example.stranger")
    private static let webKitHelper = ProcessFacts(processPath: "/System/Library/Frameworks/WebKit.framework/WebContent", teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent")
    private static let customHelper = ProcessFacts(processPath: "/Applications/Host.app/Contents/Helpers/Helper", teamID: "TEAMHELPER", signingID: "com.example.helper")
    private static let customTeamHelper = ProcessFacts(processPath: "/Applications/Render.app/Contents/MacOS/Render", teamID: "TEAMRENDER", signingID: "com.example.renderer")
    private static let unsigned = ProcessFacts(processPath: "/tmp/unsigned", teamID: "", signingID: "")
    private static let adHocSigned = ProcessFacts(processPath: "/tmp/adhoc", teamID: "", signingID: "com.example.adhoc")

    private static let processes = [
        trusted, teamWildcardMember, signingWildcardMember, authorizedTool, pathAllowedTool, clearancekitService,
        installer, stranger, webKitHelper, customHelper, customTeamHelper, unsigned, adHocSigned,
    ]

    private static let responsibleProcesses: [ResponsibleProcess] = [
        .unknown, .known(stranger), .known(trusted), .known(installer), .known(authorizedTool), .known(unsigned),
        .known(adHocSigned), .known(signingWildcardMember),
    ]

    private static let ancestorByPath = AncestorInfo(path: "/sbin/launchd-helper", teamID: "TEAMNOPE01", signingID: "com.example.launcher")
    private static let ancestorBySignature = AncestorInfo(path: "/usr/libexec/parent", teamID: "TEAMPARENT", signingID: "com.example.parent")
    private static let ancestorByTeamWildcard = AncestorInfo(path: "/usr/libexec/sibling", teamID: "TEAMWILD01", signingID: "com.example.sibling")
    private static let unrelatedAncestor = AncestorInfo(path: "/usr/libexec/unrelated", teamID: "TEAMNOPE02", signingID: "com.example.unrelated")

    private static let ancestries: [[AncestorInfo]] = [
        [],
        [ancestorByPath],
        [unrelatedAncestor, ancestorBySignature],
        [ancestorByTeamWildcard],
        [unrelatedAncestor],
    ]

    // MARK: Rules

    private static let handBuiltRules: [FAARule] = [
        FAARule(protectedPathPrefix: "/eq/process-path", allowedProcessPaths: [pathAllowedTool.processPath]),
        FAARule(protectedPathPrefix: "/eq/exact-signature", allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted")]),
        FAARule(protectedPathPrefix: "/eq/wildcard-signature", allowedSignatures: [
            ProcessSignature(teamID: "TEAMWILD01", signingID: "*"),
            ProcessSignature(teamID: "*", signingID: "com.example.anyteam"),
            ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted"),
        ]),
        FAARule(protectedPathPrefix: "/eq/valid-signing", allowedProcessPaths: [unsigned.processPath], allowedSignatures: [ProcessSignature(teamID: "*", signingID: "*")], requireValidSigning: true),
        FAARule(protectedPathPrefix: "/eq/ancestor-path", allowedAncestorProcessPaths: [ancestorByPath.path]),
        FAARule(protectedPathPrefix: "/eq/ancestor-signature", allowedAncestorSignatures: [
            ProcessSignature(teamID: "TEAMPARENT", signingID: "com.example.parent"),
            ProcessSignature(teamID: "TEAMWILD01", signingID: "*"),
        ]),
        FAARule(protectedPathPrefix: "/eq/write-only", allowedSignatures: [ProcessSignature(teamID: "TEAMWILD01", signingID: "*")]),
        FAARule(protectedPathPrefix: "/eq/write-only", allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted")], enforceOnWriteOnly: true),
        FAARule(
            protectedPathPrefix: "/eq/authorized",
            allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted")],
            authorizedSignatures: [
                ProcessSignature(teamID: "TEAMAUTH01", signingID: "com.example.authorized"),
                ProcessSignature(teamID: "*", signingID: "com.example.anyteam"),
                ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted"),
            ],
            authorizationSessionDuration: 60
        ),
        FAARule(
            protectedPathPrefix: "/eq/requires-authorization",
            allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted")],
            allowedAncestorProcessPaths: [ancestorByPath.path],
            requiresAuthorization: true
        ),
        FAARule(
            protectedPathPrefix: "/eq/custom-responsible",
            allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted"), ProcessSignature(teamID: appleTeamID, signingID: "com.apple.installer")],
            allowedAncestorSignatures: [ProcessSignature(teamID: "TEAMPARENT", signingID: "*")],
            responsibleProcessChecks: [
                ProcessSignature(teamID: "TEAMHELPER", signingID: "com.example.helper"),
                ProcessSignature(teamID: "TEAMRENDER", signingID: "*"),
                ProcessSignature(teamID: "*", signingID: "com.example.anyteam"),
            ]
        ),
        FAARule(
            protectedPathPrefix: "/eq/no-responsible-checks",
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "*")],
            responsibleProcessChecks: []
        ),
        FAARule(
            protectedPathPrefix: "/eq/every-responsible",
            allowedProcessPaths: [unsigned.processPath],
            allowedAncestorProcessPaths: [ancestorByPath.path],
            responsibleProcessChecks: [ProcessSignature(teamID: "*", signingID: "*")]
        ),
        FAARule(protectedPathPrefix: "/eq/nested", allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "*")]),
        FAARule(protectedPathPrefix: "/eq/nested/inner", allowedSignatures: [ProcessSignature(teamID: "TEAMWILD01", signingID: "*")]),
        FAARule(protectedPathPrefix: "/eq/nested/*/glob", requiresAuthorization: true),
        FAARule(
            protectedPathPrefix: "/eq/all-nested/**/secret",
            allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted")],
            doubleStarParentMatching: .allNestedDirectories
        ),
        FAARule(
            protectedPathPrefix: "/eq/stop-at/**/secret",
            allowedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "com.example.trusted")],
            doubleStarParentMatching: .stopAtDoubleStar
        ),
    ]

    private static let rules = faaPolicy + handBuiltRules

    // MARK: Paths

    private static let primaryPaths = [
        "/Library/Application Support/clearancekit/rules.db",
        "/Library/Application Support",
        "/etc/pam.d/sudo",
        "/etc",
        "/eq",
        "/eq/process-path/file",
        "/eq/exact-signature/file",
        "/eq/wildcard-signature/file",
        "/eq/valid-signing/file",
        "/eq/ancestor-path/file",
        "/eq/ancestor-signature/file",
        "/eq/write-only/file",
        "/eq/authorized/file",
        "/eq/requires-authorization/file",
        "/eq/custom-responsible/file",
        "/eq/no-responsible-checks/file",
        "/eq/every-responsible/file",
        "/eq/nested/file",
        "/eq/nested/inner/file",
        "/eq/nested/dir/glob/file",
        "/eq/nested/dir",
        "/eq/all-nested/a/b/secret/file",
        "/eq/all-nested/a",
        "/eq/stop-at/a/secret/file",
        "/eq/stop-at/a",
        "/eq/stop-at",
        "/unprotected/file",
    ]

    private static let secondaryPaths = ["/eq/write-only/target", "/eq/authorized/target", "/unprotected/target", "/eq/exact-signature/target"]
    private static let reaches: [OperationReach] = [.singlePath, .subtree]
    private static let accessKinds: [AccessKind] = [.read, .write]

    // MARK: Mapping

    private struct Scenario: CustomStringConvertible {
        let path: String
        let secondaryPath: String?
        let reach: OperationReach
        let accessKind: AccessKind
        let process: ProcessFacts
        let responsibleProcess: ResponsibleProcess
        let ancestors: [AncestorInfo]
        let responsibleAncestors: [AncestorInfo]

        var subject: PolicySubject {
            PolicySubject(process: process, ancestors: ancestors, responsibleProcess: responsibleProcess, responsibleAncestors: responsibleAncestors)
        }

        var description: String {
            "path \(path) secondary \(secondaryPath ?? "none") reach \(reach) access \(accessKind) process \(process.teamID):\(process.signingID) responsible \(responsibleProcess) ancestors \(ancestors.map(\.path)) responsible ancestors \(responsibleAncestors.map(\.path))"
        }
    }

    private static func celFacts(_ facts: ProcessFacts) -> CELProcessFacts {
        CELProcessFacts(path: facts.processPath, teamID: facts.teamID, signingID: facts.signingID)
    }

    private static func celFacts(_ ancestor: AncestorInfo) -> CELProcessFacts {
        CELProcessFacts(path: ancestor.path, teamID: ancestor.teamID, signingID: ancestor.signingID)
    }

    private static func celAccess(_ accessKind: AccessKind) -> CELAccessKind {
        switch accessKind {
        case .read: return .read
        case .write: return .write
        }
    }

    private static func celResponsible(_ responsibleProcess: ResponsibleProcess) -> CELProcessFacts? {
        switch responsibleProcess {
        case .known(let facts): return celFacts(facts)
        case .unknown: return nil
        }
    }

    private static func request(for scenario: Scenario) -> CELPolicyRequest {
        let processAncestors = scenario.ancestors.map(celFacts)
        let responsibleAncestors = scenario.responsibleAncestors.map(celFacts)
        return CELPolicyRequest(
            path: scenario.path,
            secondaryPath: scenario.secondaryPath,
            reach: scenario.reach,
            access: celAccess(scenario.accessKind),
            operation: "open",
            process: celFacts(scenario.process),
            responsible: celResponsible(scenario.responsibleProcess),
            processAncestors: { processAncestors },
            responsibleAncestors: { responsibleAncestors }
        )
    }

    private static func expectedDecision(_ decision: PolicyDecision) -> CELPolicyDecision? {
        switch decision {
        case .allowed(let ruleID, _, _, _, _): return .decided(.allow, ruleID: ruleID)
        case .denied(let ruleID, _, _, _, _): return .decided(.deny, ruleID: ruleID)
        case .requiresAuthorization(let ruleID, _, _, _, _, _, _): return .decided(.requireAuthorization, ruleID: ruleID)
        case .noRuleApplies: return .noRuleApplies
        case .globallyAllowed, .jailAllowed, .jailDenied: return nil
        }
    }

    private static var scenarios: [Scenario] {
        var scenarios: [Scenario] = []
        for (pathIndex, path) in primaryPaths.enumerated() {
            let rotatedSecondaryPath = secondaryPaths[pathIndex % secondaryPaths.count]
            for secondaryPath in [nil, rotatedSecondaryPath] {
                for reach in reaches {
                    for accessKind in accessKinds {
                        for process in processes {
                            for responsibleProcess in responsibleProcesses {
                                for (index, ancestors) in ancestries.enumerated() {
                                    let responsibleAncestors = ancestries[(index + 1) % ancestries.count]
                                    scenarios.append(Scenario(
                                        path: path,
                                        secondaryPath: secondaryPath,
                                        reach: reach,
                                        accessKind: accessKind,
                                        process: process,
                                        responsibleProcess: responsibleProcess,
                                        ancestors: ancestors,
                                        responsibleAncestors: responsibleAncestors
                                    ))
                                }
                            }
                        }
                    }
                }
            }
        }
        return scenarios
    }

    @Test("CELPolicy gives the same decision kind and rule ID as checkFAAPolicy")
    func celPolicyMatchesCheckFAAPolicy() throws {
        let celRules = try Self.rules.map { try FAARuleTranslator.compile($0).get() }
        let policy = CELPolicy(rules: celRules)
        var mismatches: [String] = []
        var observedDecisions: Set<String> = []

        for scenario in Self.scenarios {
            let current = checkFAAPolicy(
                rules: Self.rules,
                path: scenario.path,
                secondaryPath: scenario.secondaryPath,
                reach: scenario.reach,
                subject: scenario.subject,
                accessKind: scenario.accessKind
            )
            guard let expected = Self.expectedDecision(current) else {
                mismatches.append("\(scenario): checkFAAPolicy gave \(current.reason), which has no CEL equivalent")
                continue
            }
            let actual = policy.decide(Self.request(for: scenario))
            observedDecisions.insert(Self.kind(of: expected))
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
        #expect(observedDecisions == ["allow", "deny", "requireAuthorization", "noRuleApplies"])
    }

    @Test("subtree reach separates allNestedDirectories from stopAtDoubleStar")
    func subtreeReachSeparatesDoubleStarModes() throws {
        let celRules = try Self.rules.map { try FAARuleTranslator.compile($0).get() }
        let policy = CELPolicy(rules: celRules)
        let allNestedRule = try #require(Self.handBuiltRules.first { $0.protectedPathPrefix == "/eq/all-nested/**/secret" })
        let scenarios = ["/eq/all-nested/a", "/eq/stop-at/a"].map { path in
            Scenario(
                path: path,
                secondaryPath: nil,
                reach: .subtree,
                accessKind: .read,
                process: Self.stranger,
                responsibleProcess: .unknown,
                ancestors: [],
                responsibleAncestors: []
            )
        }

        let decisions = scenarios.map { policy.decide(Self.request(for: $0)) }

        #expect(decisions == [.decided(.deny, ruleID: allNestedRule.id), .noRuleApplies])
    }

    private static func kind(of decision: CELPolicyDecision) -> String {
        switch decision {
        case .noRuleApplies: return "noRuleApplies"
        case .decided(.allow, _): return "allow"
        case .decided(.deny, _): return "deny"
        case .decided(.requireAuthorization, _): return "requireAuthorization"
        case .failed: return "failed"
        }
    }
}
