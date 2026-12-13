import Foundation
import Testing

@Suite("Policy decider")
struct PolicyDeciderTests {
    private static let operation = "open"
    private static let stranger = ProcessFacts(processPath: "/tmp/stranger", teamID: "TEAMSTRANG", signingID: "com.example.stranger")
    private static let launcher = AncestorInfo(path: "/usr/libexec/launcher", teamID: "TEAMLAUNCH", signingID: "com.example.launcher")

    private func strangerQuery(path: String, allowCacheScope: CELAllowCacheScope = .requestedAndOtherAccess) -> PolicyQuery {
        PolicyQuery(
            path: path,
            secondaryPath: nil,
            reach: .singlePath,
            accessKind: .write,
            operation: Self.operation,
            allowCacheScope: allowCacheScope,
            subject: PolicySubject(process: Self.stranger, ancestors: { [Self.launcher] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] })
        )
    }

    private func denyingPolicy() -> EnforcedPolicy {
        TranslatedRulePolicy.enforced([FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/usr/bin/allowed"])])
    }

    private func isGloballyAllowedDecision(_ decision: PolicyDecision) -> Bool {
        guard case .globallyAllowed = decision else { return false }
        return true
    }

    @Test("the global allowlist allows before the CEL policy runs")
    func globalAllowlistAllowsBeforeCELPolicy() {
        let allowlist = [AllowlistEntry(processPath: Self.stranger.processPath)]

        let decision = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: denyingPolicy(), allowlist: allowlist, ancestorAllowlist: []).decision

        #expect(isGloballyAllowedDecision(decision))
    }

    @Test("the ancestor allowlist allows before the CEL policy runs")
    func ancestorAllowlistAllowsBeforeCELPolicy() {
        let ancestorAllowlist = [AncestorAllowlistEntry(processPath: Self.launcher.path)]

        let decision = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: denyingPolicy(), allowlist: [], ancestorAllowlist: ancestorAllowlist).decision

        #expect(isGloballyAllowedDecision(decision))
    }

    @Test("without an allowlist entry, the CEL policy denies the stranger")
    func celPolicyDeniesWithoutAllowlist() {
        let decision = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: denyingPolicy(), allowlist: [], ancestorAllowlist: []).decision

        #expect(decision.isAllowed == false)
    }

    private func allowingPolicy() -> EnforcedPolicy {
        TranslatedRulePolicy.enforced([FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: [Self.stranger.processPath])])
    }

    @Test("a global allowlist allow from the decider is not cacheable")
    func globalAllowlistAllowIsNotCacheable() {
        let allowlist = [AllowlistEntry(processPath: Self.stranger.processPath)]

        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: allowingPolicy(), allowlist: allowlist, ancestorAllowlist: [])

        #expect(isGloballyAllowedDecision(outcome.decision))
        #expect(outcome.ruleAllowCacheability == .notCacheable)
    }

    @Test("a stable CEL allow on an open is cacheable")
    func stableCELAllowOnOpenIsCacheable() {
        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file"), policy: allowingPolicy(), allowlist: [], ancestorAllowlist: [])

        #expect(outcome.decision.isAllowed)
        #expect(outcome.ruleAllowCacheability == .cacheable)
    }

    @Test("a stable CEL allow for a query with the notCached scope is not cacheable")
    func notCachedQueryIsNotCacheable() {
        let outcome = PolicyDecider.decide(strangerQuery(path: "/protected/file", allowCacheScope: .notCached), policy: allowingPolicy(), allowlist: [], ancestorAllowlist: [])

        #expect(outcome.decision.isAllowed)
        #expect(outcome.ruleAllowCacheability == .notCacheable)
    }
}
