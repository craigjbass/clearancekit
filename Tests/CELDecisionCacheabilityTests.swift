import Foundation
import Testing

@Suite("CEL decision cacheability")
struct CELDecisionCacheabilityTests {
    private static let allowedProcess = CELProcessFacts(path: "/Applications/A.app/Contents/MacOS/A", teamID: "T", signingID: "a")
    private static let stranger = CELProcessFacts(path: "/tmp/stranger", teamID: "STRANGER", signingID: "com.example.stranger")
    private static let webKitHelper = CELProcessFacts(
        path: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
        teamID: appleTeamID,
        signingID: "com.apple.WebKit.Networking"
    )

    private func policy(for rule: FAARule) -> CELPolicy {
        CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [rule],
            userCELRules: []
        )).policy
    }

    private func openRequest(access: CELAccessKind, process: CELProcessFacts, responsible: CELProcessFacts?) -> CELPolicyRequest {
        CELPolicyRequest(
            path: "/p/file",
            secondaryPath: nil,
            reach: .singlePath,
            access: access,
            operation: FileOperationName.open,
            process: process,
            responsible: responsible,
            processAncestors: { [] },
            responsibleAncestors: { [] }
        )
    }

    private enum FileOperationName {
        static let open = "open"
    }

    private func isAllow(_ decision: CELPolicyDecision) -> Bool {
        guard case .decided(let verdict) = decision else { return false }
        return verdict.decision == .allow
    }

    @Test("a translated rule gives an allowed non-WebKit process a cacheable allow")
    func allowedNonWebKitProcessIsCacheable() {
        let policy = policy(for: FAARule(protectedPathPrefix: "/p", allowedSignatures: [ProcessSignature(teamID: "T", signingID: "a")]))

        let decision = policy.decide(openRequest(access: .read, process: Self.allowedProcess, responsible: nil), cacheScope: .requestedAndOtherAccess)

        #expect(isAllow(decision.decision))
        #expect(decision.cacheability == .cacheable)
    }

    @Test("a translated rule gives a WebKit helper a not cacheable allow")
    func webKitHelperAllowIsNotCacheable() {
        let policy = policy(for: FAARule(protectedPathPrefix: "/p", allowedSignatures: [ProcessSignature(teamID: "T", signingID: "a")]))

        let decision = policy.decide(openRequest(access: .read, process: Self.webKitHelper, responsible: Self.allowedProcess), cacheScope: .requestedAndOtherAccess)

        #expect(isAllow(decision.decision))
        #expect(decision.cacheability == .notCacheable)
    }

    @Test("a translated write-only rule caches a read only for a process that may also write")
    func writeOnlyRuleCachesReadOnlyForProcessThatMayWrite() {
        let policy = policy(for: FAARule(protectedPathPrefix: "/p", allowedSignatures: [ProcessSignature(teamID: "T", signingID: "a")], enforceOnWriteOnly: true))

        let allowedWriter = policy.decide(openRequest(access: .read, process: Self.allowedProcess, responsible: nil), cacheScope: .requestedAndOtherAccess)
        let stranger = policy.decide(openRequest(access: .read, process: Self.stranger, responsible: nil), cacheScope: .requestedAndOtherAccess)

        #expect(allowedWriter.decision == .noRuleApplies)
        #expect(allowedWriter.cacheability == .cacheable)
        #expect(stranger.decision == .noRuleApplies)
        #expect(stranger.cacheability == .notCacheable)
    }
}
