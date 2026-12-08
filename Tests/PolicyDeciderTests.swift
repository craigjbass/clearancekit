import Foundation
import Testing

@Suite("Policy decider")
struct PolicyDeciderTests {
    private static let maximumReportedMismatches = 20
    private static let operation = "open"
    private static let stranger = ProcessFacts(processPath: "/tmp/stranger", teamID: "TEAMSTRANG", signingID: "com.example.stranger")
    private static let launcher = AncestorInfo(path: "/usr/libexec/launcher", teamID: "TEAMLAUNCH", signingID: "com.example.launcher")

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

    private func query(for scenario: FAARuleTranslationEquivalenceTests.Scenario) -> PolicyQuery {
        PolicyQuery(
            path: scenario.path,
            secondaryPath: scenario.secondaryPath,
            reach: scenario.reach,
            accessKind: scenario.accessKind,
            operation: Self.operation,
            allowCacheScope: .requestedAndOtherAccess,
            subject: scenario.subject
        )
    }

    private func strangerQuery(path: String, allowCacheScope: CELAllowCacheScope = .requestedAndOtherAccess) -> PolicyQuery {
        PolicyQuery(
            path: path,
            secondaryPath: nil,
            reach: .singlePath,
            accessKind: .write,
            operation: Self.operation,
            allowCacheScope: allowCacheScope,
            subject: PolicySubject(process: Self.stranger, ancestors: [Self.launcher], responsibleProcess: .unknown, responsibleAncestors: [])
        )
    }

    private func denyingPolicies() -> [EnforcedPolicy] {
        let rule = FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/usr/bin/allowed"])
        let decidingPolicy = CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [rule],
            userCELRules: []
        ))
        return [.currentEngine([rule]), .cel(decidingPolicy)]
    }

    private func isGloballyAllowedDecision(_ decision: PolicyDecision) -> Bool {
        guard case .globallyAllowed = decision else { return false }
        return true
    }

    @Test("with FAARules only, the CEL engine gives the same decision as the current engine for every scenario")
    func celEngineEqualsCurrentEngine() {
        let userRules = FAARuleTranslationEquivalenceTests.handBuiltRules
        let decidingPolicy = CELDecidingPolicy(CELPolicySources(
            builtinRules: faaPolicy,
            managedRules: [],
            managedCELRules: [],
            userRules: userRules,
            userCELRules: []
        ))
        let currentEngine = EnforcedPolicy.currentEngine(faaPolicy + userRules)
        let celEngine = EnforcedPolicy.cel(decidingPolicy)
        var mismatches: [String] = []
        var observedKinds: Set<String> = []

        for scenario in FAARuleTranslationEquivalenceTests.scenarios {
            let scenarioQuery = query(for: scenario)
            let expected = ComparedDecision(PolicyDecider.decide(scenarioQuery, policy: currentEngine, allowlist: [], ancestorAllowlist: []).decision)
            let actual = ComparedDecision(PolicyDecider.decide(scenarioQuery, policy: celEngine, allowlist: [], ancestorAllowlist: []).decision)
            observedKinds.insert(expected.kind)
            guard actual != expected else { continue }
            mismatches.append("\(scenario): expected \(expected), got \(actual)")
        }

        #expect(mismatches.isEmpty, "\(mismatches.count) mismatches, first: \(mismatches.prefix(Self.maximumReportedMismatches).joined(separator: "\n"))")
        #expect(observedKinds == ["allowed", "denied", "requiresAuthorization", "noRuleApplies"])
    }

    @Test("the global allowlist allows before either engine runs")
    func globalAllowlistAllowsBeforeEitherEngine() {
        let allowlist = [AllowlistEntry(processPath: Self.stranger.processPath)]

        for policy in denyingPolicies() {
            let decision = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: policy, allowlist: allowlist, ancestorAllowlist: []).decision
            #expect(isGloballyAllowedDecision(decision), "\(policy)")
        }
    }

    @Test("the ancestor allowlist allows before either engine runs")
    func ancestorAllowlistAllowsBeforeEitherEngine() {
        let ancestorAllowlist = [AncestorAllowlistEntry(processPath: Self.launcher.path)]

        for policy in denyingPolicies() {
            let decision = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: policy, allowlist: [], ancestorAllowlist: ancestorAllowlist).decision
            #expect(isGloballyAllowedDecision(decision), "\(policy)")
        }
    }

    @Test("without an allowlist entry, both engines deny the stranger")
    func bothEnginesDenyWithoutAllowlist() {
        for policy in denyingPolicies() {
            let decision = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: policy, allowlist: [], ancestorAllowlist: []).decision
            #expect(decision.isAllowed == false, "\(policy)")
        }
    }

    private func allowingPolicies() -> (currentEngine: EnforcedPolicy, cel: EnforcedPolicy) {
        let rule = FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: [Self.stranger.processPath])
        let decidingPolicy = CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [rule],
            userCELRules: []
        ))
        return (.currentEngine([rule]), .cel(decidingPolicy))
    }

    @Test("the current engine is never cacheable")
    func currentEngineIsNeverCacheable() {
        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: allowingPolicies().currentEngine, allowlist: [], ancestorAllowlist: [])

        #expect(outcome.decision.isAllowed)
        #expect(outcome.ruleAllowCacheability == .notCacheable)
    }

    @Test("a global allowlist allow from the decider is not cacheable")
    func globalAllowlistAllowIsNotCacheable() {
        let allowlist = [AllowlistEntry(processPath: Self.stranger.processPath)]

        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: allowingPolicies().cel, allowlist: allowlist, ancestorAllowlist: [])

        #expect(isGloballyAllowedDecision(outcome.decision))
        #expect(outcome.ruleAllowCacheability == .notCacheable)
    }

    @Test("a stable CEL allow on an open is cacheable")
    func stableCELAllowOnOpenIsCacheable() {
        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: allowingPolicies().cel, allowlist: [], ancestorAllowlist: [])

        #expect(outcome.decision.isAllowed)
        #expect(outcome.ruleAllowCacheability == .cacheable)
    }

    @Test("a stable CEL allow for a query with the notCached scope is not cacheable")
    func notCachedQueryIsNotCacheable() {
        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file", allowCacheScope: .notCached), policy: allowingPolicies().cel, allowlist: [], ancestorAllowlist: [])

        #expect(outcome.decision.isAllowed)
        #expect(outcome.ruleAllowCacheability == .notCacheable)
    }

    @Test("a query built from an event keeps the scope it is given, not the scope of the event")
    func queryFromEventKeepsGivenScope() {
        let openEvent = FileAuthEvent(
            correlationID: UUID(),
            operation: .open,
            accessKind: .read,
            path: "/protected/file",
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: ProcessIdentity(pid: 100, pidVersion: 1),
            responsibleIdentity: ProcessIdentity(pid: 100, pidVersion: 1),
            processID: 100,
            parentPID: 1,
            parentPIDVersion: 0,
            processPath: Self.stranger.processPath,
            teamID: Self.stranger.teamID,
            signingID: Self.stranger.signingID,
            uid: 501,
            gid: 20,
            ttyPath: nil,
            deadline: 0,
            respond: { _, _ in }
        )
        let subject = PolicySubject(process: Self.stranger, ancestors: [], responsibleProcess: .unknown, responsibleAncestors: [])

        let query = PolicyQuery(event: openEvent, subject: subject, allowCacheScope: .notCached)

        #expect(query.allowCacheScope == .notCached)
    }
}
