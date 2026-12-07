import Foundation
import Testing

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

    static let handBuiltRules: [FAARule] = [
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

    static let rules = faaPolicy + handBuiltRules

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

    struct Scenario: CustomStringConvertible {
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

    static func request(for scenario: Scenario) -> CELPolicyRequest {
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

    private static func expectedDecision(_ decision: PolicyDecision) -> CELPolicyDecisionSummary? {
        switch decision {
        case .allowed(let ruleID, _, _, _, _): return .decided(.allow, ruleID: ruleID)
        case .denied(let ruleID, _, _, _, _): return .decided(.deny, ruleID: ruleID)
        case .requiresAuthorization(let ruleID, _, _, _, _, _, _): return .decided(.requireAuthorization, ruleID: ruleID)
        case .noRuleApplies: return .noRuleApplies
        case .globallyAllowed, .jailAllowed, .jailDenied: return nil
        }
    }

    static var scenarios: [Scenario] {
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
            let actual = policy.decide(Self.request(for: scenario)).summary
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

        let decisions = scenarios.map { policy.decide(Self.request(for: $0)).summary }

        #expect(decisions == [.decided(.deny, ruleID: allNestedRule.id), .noRuleApplies])
    }

    private static func kind(of decision: CELPolicyDecisionSummary) -> String {
        switch decision {
        case .noRuleApplies: return "noRuleApplies"
        case .decided(.allow, _): return "allow"
        case .decided(.deny, _): return "deny"
        case .decided(.requireAuthorization, _): return "requireAuthorization"
        case .failed: return "failed"
        }
    }

    // MARK: Decision details

    private struct DecisionDetails: Equatable, CustomStringConvertible {
        let checkedProcess: CELCheckedProcess
        let sessions: [AuthorizationSessionRequirement]

        var description: String {
            "checked process \(checkedProcess) sessions \(sessions.map { "\($0.rulePrefix) \($0.sessionDuration)" })"
        }
    }

    private static func celCheckedProcess(_ checkedProcess: CheckedProcess) -> CELCheckedProcess {
        switch checkedProcess {
        case .itself: return .itself
        case .responsible(let facts): return .responsible(celFacts(facts))
        case .unknownResponsible: return .unknownResponsible
        }
    }

    private static func expectedDetails(_ decision: PolicyDecision) -> DecisionDetails {
        DecisionDetails(checkedProcess: celCheckedProcess(decision.checkedProcess), sessions: decision.authorizationSessions)
    }

    private static func actualDetails(_ decision: CELPolicyDecision) -> DecisionDetails {
        switch decision {
        case .decided(let verdict):
            return DecisionDetails(checkedProcess: verdict.checkedProcess, sessions: decision.authorizationSessions)
        case .noRuleApplies, .failed:
            return DecisionDetails(checkedProcess: .itself, sessions: decision.authorizationSessions)
        }
    }

    @Test("CELPolicy gives the same checked process and sessions as checkFAAPolicy")
    func celPolicyMatchesCheckFAAPolicyDetails() throws {
        let celRules = try Self.rules.map { try FAARuleTranslator.compile($0).get() }
        let policy = CELPolicy(rules: celRules)
        var mismatches: [String] = []
        var observedCheckedProcesses: Set<String> = []
        var maximumSessionCount = 0

        for scenario in Self.scenarios {
            let current = checkFAAPolicy(
                rules: Self.rules,
                path: scenario.path,
                secondaryPath: scenario.secondaryPath,
                reach: scenario.reach,
                subject: scenario.subject,
                accessKind: scenario.accessKind
            )
            let expected = Self.expectedDetails(current)
            let actual = Self.actualDetails(policy.decide(Self.request(for: scenario)))
            observedCheckedProcesses.insert(Self.kind(of: expected.checkedProcess))
            maximumSessionCount = max(maximumSessionCount, expected.sessions.count)
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
        #expect(observedCheckedProcesses == ["itself", "responsible", "unknownResponsible"])
        #expect(maximumSessionCount >= 2)
    }

    private static let firstSessionRule = FAARule(protectedPathPrefix: "/sessions/first", requiresAuthorization: true, authorizationSessionDuration: 60)
    private static let secondSessionRule = FAARule(protectedPathPrefix: "/sessions/second", requiresAuthorization: true, authorizationSessionDuration: 120)
    private static let thirdSessionRule = FAARule(
        protectedPathPrefix: "/sessions/third",
        authorizedSignatures: [ProcessSignature(teamID: "TEAMTRUST1", signingID: "*")],
        authorizationSessionDuration: 180
    )
    private static let sessionRules = [firstSessionRule, secondSessionRule, thirdSessionRule]

    private static func sessionScenario(path: String, secondaryPath: String?, reach: OperationReach) -> Scenario {
        Scenario(
            path: path,
            secondaryPath: secondaryPath,
            reach: reach,
            accessKind: .write,
            process: trusted,
            responsibleProcess: .unknown,
            ancestors: [],
            responsibleAncestors: []
        )
    }

    private static func sessionsOfBothEngines(for scenario: Scenario) throws -> (current: [AuthorizationSessionRequirement], cel: [AuthorizationSessionRequirement]) {
        let celRules = try sessionRules.map { try FAARuleTranslator.compile($0).get() }
        let current = checkFAAPolicy(
            rules: sessionRules,
            path: scenario.path,
            secondaryPath: scenario.secondaryPath,
            reach: scenario.reach,
            subject: scenario.subject,
            accessKind: scenario.accessKind
        )
        let cel = CELPolicy(rules: celRules).decide(request(for: scenario))
        return (current.authorizationSessions, cel.authorizationSessions)
    }

    @Test("a secondary path with two REQUIRE_AUTHORIZATION rules gives the same sessions as checkFAAPolicy")
    func secondaryPathSessionsMatchCheckFAAPolicy() throws {
        let scenario = Self.sessionScenario(path: "/sessions/first/a", secondaryPath: "/sessions/second/b", reach: .singlePath)

        let sessions = try Self.sessionsOfBothEngines(for: scenario)

        #expect(sessions.current.map(\.rulePrefix) == ["/sessions/first", "/sessions/second"])
        #expect(sessions.cel == sessions.current)
    }

    @Test("subtree reach over REQUIRE_AUTHORIZATION rules gives the same sessions as checkFAAPolicy")
    func subtreeSessionsMatchCheckFAAPolicy() throws {
        let scenario = Self.sessionScenario(path: "/sessions", secondaryPath: nil, reach: .subtree)

        let sessions = try Self.sessionsOfBothEngines(for: scenario)

        #expect(sessions.current.map(\.rulePrefix) == ["/sessions/first", "/sessions/second", "/sessions/third"])
        #expect(sessions.cel == sessions.current)
    }

    @Test("subtree reach with a secondary path gives the same sessions as checkFAAPolicy")
    func subtreeWithSecondaryPathSessionsMatchCheckFAAPolicy() throws {
        let scenario = Self.sessionScenario(path: "/sessions/first", secondaryPath: "/sessions/third/b", reach: .subtree)

        let sessions = try Self.sessionsOfBothEngines(for: scenario)

        #expect(sessions.current.map(\.rulePrefix) == ["/sessions/first", "/sessions/third"])
        #expect(sessions.cel == sessions.current)
    }

    private static func kind(of checkedProcess: CELCheckedProcess) -> String {
        switch checkedProcess {
        case .itself: return "itself"
        case .responsible: return "responsible"
        case .unknownResponsible: return "unknownResponsible"
        }
    }
}
