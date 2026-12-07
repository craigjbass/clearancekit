import Foundation
import Testing

@Suite("CEL policy decision mapping")
struct CELPolicyDecisionMappingTests {
    private static let rule = CELRuleIdentity(id: UUID(), source: .mdm, appliesPath: "/etc/pam.d", title: "Protect PAM configuration")
    private static let host = CELProcessFacts(path: "/Applications/Host.app/Contents/MacOS/Host", teamID: "HOSTTEAM01", signingID: "com.example.host")
    private static let hostFacts = ProcessFacts(processPath: "/Applications/Host.app/Contents/MacOS/Host", teamID: "HOSTTEAM01", signingID: "com.example.host")
    private static let sessionDuration: TimeInterval = 45
    private static let additionalSession = AuthorizationSessionRequirement(rulePrefix: "/etc/sudoers.d", sessionDuration: 90)

    private struct MappedDecision: Equatable {
        let kind: String
        let ruleID: UUID
        let ruleName: String
        let ruleSource: RuleSource
        let criterion: String
        let checkedProcess: CheckedProcess
        let sessions: [AuthorizationSessionRequirement]
    }

    private enum MappingTestFailure: Error {
        case noRuleDecision
    }

    private func mapped(_ decision: PolicyDecision) throws -> MappedDecision {
        switch decision {
        case .allowed(let ruleID, let ruleName, let ruleSource, let criterion, let checkedProcess):
            return MappedDecision(kind: "allowed", ruleID: ruleID, ruleName: ruleName, ruleSource: ruleSource, criterion: criterion, checkedProcess: checkedProcess, sessions: [])
        case .denied(let ruleID, let ruleName, let ruleSource, let criterion, let checkedProcess):
            return MappedDecision(kind: "denied", ruleID: ruleID, ruleName: ruleName, ruleSource: ruleSource, criterion: criterion, checkedProcess: checkedProcess, sessions: [])
        case .requiresAuthorization(let ruleID, let ruleName, let ruleSource, let criterion, _, let identifiedProcess, _):
            return MappedDecision(
                kind: "requiresAuthorization",
                ruleID: ruleID,
                ruleName: ruleName,
                ruleSource: ruleSource,
                criterion: criterion,
                checkedProcess: identifiedProcess.checkedProcess,
                sessions: decision.authorizationSessions
            )
        case .globallyAllowed, .noRuleApplies, .jailAllowed, .jailDenied:
            throw MappingTestFailure.noRuleDecision
        }
    }

    private func decided(_ decision: CELDecision, checkedProcess: CELCheckedProcess, additionalSessions: [AuthorizationSessionRequirement] = []) -> CELPolicyDecision {
        .decided(CELRuleVerdict(
            decision: decision,
            rule: Self.rule,
            checkedProcess: checkedProcess,
            sessionDuration: Self.sessionDuration,
            additionalSessions: additionalSessions
        ))
    }

    private func expected(_ kind: String, criterion: String, checkedProcess: CheckedProcess, sessions: [AuthorizationSessionRequirement] = []) -> MappedDecision {
        MappedDecision(
            kind: kind,
            ruleID: Self.rule.id,
            ruleName: "/etc/pam.d",
            ruleSource: .mdm,
            criterion: criterion,
            checkedProcess: checkedProcess,
            sessions: sessions
        )
    }

    @Test("noRuleApplies maps to noRuleApplies")
    func noRuleAppliesMapsToNoRuleApplies() {
        let decision = CELPolicyDecisionMapping.policyDecision(.noRuleApplies)

        guard case .noRuleApplies = decision else {
            Issue.record("expected noRuleApplies, got \(decision.reason)")
            return
        }
    }

    @Test("ALLOW maps to allowed with the applies path as rule name and the title as criterion")
    func allowMapsToAllowed() throws {
        let decision = CELPolicyDecisionMapping.policyDecision(decided(.allow, checkedProcess: .responsible(Self.host)))

        #expect(try mapped(decision) == expected("allowed", criterion: "CEL: Protect PAM configuration", checkedProcess: .responsible(Self.hostFacts)))
    }

    @Test("DENY maps to denied with the title as criterion")
    func denyMapsToDenied() throws {
        let decision = CELPolicyDecisionMapping.policyDecision(decided(.deny, checkedProcess: .unknownResponsible))

        #expect(try mapped(decision) == expected("denied", criterion: "CEL: Protect PAM configuration", checkedProcess: .unknownResponsible))
    }

    @Test("REQUIRE_AUTHORIZATION on the process itself maps to requiresAuthorization with every session")
    func requireAuthorizationOnItselfMapsToRequiresAuthorization() throws {
        let decision = CELPolicyDecisionMapping.policyDecision(decided(.requireAuthorization, checkedProcess: .itself, additionalSessions: [Self.additionalSession]))

        #expect(try mapped(decision) == expected(
            "requiresAuthorization",
            criterion: "CEL: Protect PAM configuration",
            checkedProcess: .itself,
            sessions: [AuthorizationSessionRequirement(rulePrefix: "/etc/pam.d", sessionDuration: Self.sessionDuration), Self.additionalSession]
        ))
    }

    @Test("REQUIRE_AUTHORIZATION on a known responsible process maps to requiresAuthorization for that process")
    func requireAuthorizationOnResponsibleMapsToRequiresAuthorization() throws {
        let decision = CELPolicyDecisionMapping.policyDecision(decided(.requireAuthorization, checkedProcess: .responsible(Self.host)))

        #expect(try mapped(decision) == expected(
            "requiresAuthorization",
            criterion: "CEL: Protect PAM configuration",
            checkedProcess: .responsible(Self.hostFacts),
            sessions: [AuthorizationSessionRequirement(rulePrefix: "/etc/pam.d", sessionDuration: Self.sessionDuration)]
        ))
    }

    @Test("REQUIRE_AUTHORIZATION with an unknown responsible process maps to a deny")
    func requireAuthorizationWithUnknownResponsibleMapsToDeny() throws {
        let decision = CELPolicyDecisionMapping.policyDecision(decided(.requireAuthorization, checkedProcess: .unknownResponsible))

        #expect(try mapped(decision) == expected(
            "denied",
            criterion: "CEL: Protect PAM configuration: known responsible process required",
            checkedProcess: .unknownResponsible
        ))
    }

    @Test("a failed evaluation maps to a deny on the process itself")
    func failedMapsToDeny() throws {
        let decision = CELPolicyDecisionMapping.policyDecision(.failed(.evaluationFailed("fake failure"), rule: Self.rule))

        #expect(try mapped(decision) == expected("denied", criterion: "CEL: Protect PAM configuration: evaluation failed", checkedProcess: .itself))
    }
}
