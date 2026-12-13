//
//  PolicyDecision+AuthorizationTests.swift
//  clearancekitTests
//

import Foundation
import Testing

@Suite("Authorization decisions")
struct PolicyDecisionAuthorizationTests {
    @Test("authorizedSignatures match returns requiresAuthorization")
    func authorizedSignatureRequestsPrompt() {
        let rule = FAARule(
            protectedPathPrefix: "/Secrets",
            authorizedSignatures: [ProcessSignature(teamID: "ABCDE12345", signingID: "com.example.app")],
            authorizationSessionDuration: 600
        )
        let decision = decideTranslatedRules(
            rules: [rule], path: "/Secrets/file.txt", subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "ABCDE12345", signingID: "com.example.app"),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .write
        )
        guard case .requiresAuthorization(_, _, _, let criterion, let duration, _, _) = decision else {
            Issue.record("expected requiresAuthorization, got \(decision)"); return
        }
        #expect(criterion == "CEL: /Secrets")
        #expect(duration == 600)
        #expect(decision.isAllowed == false)
    }

    @Test("requiresAuthorization with a valid team ID returns requiresAuthorization")
    func catchAllRequiresAuthorization() {
        let rule = FAARule(
            protectedPathPrefix: "/Secrets",
            requiresAuthorization: true
        )
        let decision = decideTranslatedRules(
            rules: [rule], path: "/Secrets/file.txt", subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "ABCDE12345", signingID: "com.example.app"),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .write
        )
        guard case .requiresAuthorization(_, _, _, let criterion, _, _, _) = decision else {
            Issue.record("expected requiresAuthorization, got \(decision)"); return
        }
        #expect(criterion == "CEL: /Secrets")
    }

    @Test("requiresAuthorization with empty team ID falls through to denied")
    func unsignedBypassesPromptAndIsDenied() {
        let rule = FAARule(
            protectedPathPrefix: "/Secrets",
            requiresAuthorization: true
        )
        let decision = decideTranslatedRules(
            rules: [rule], path: "/Secrets/file.txt", subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "", signingID: ""),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .write
        )
        if case .requiresAuthorization = decision {
            Issue.record("unsigned process must not get a Touch ID prompt")
        }
        #expect(decision.isAllowed == false)
    }

    @Test("allowedSignatures takes priority over authorizedSignatures")
    func allowedBeatsAuthorized() {
        let signature = ProcessSignature(teamID: "ABCDE12345", signingID: "com.example.app")
        let rule = FAARule(
            protectedPathPrefix: "/Secrets",
            allowedSignatures: [signature],
            authorizedSignatures: [signature],
            requiresAuthorization: true
        )
        let decision = decideTranslatedRules(
            rules: [rule], path: "/Secrets/file.txt", subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "ABCDE12345", signingID: "com.example.app"),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .write
        )
        guard case .allowed = decision else {
            Issue.record("expected .allowed, got \(decision)"); return
        }
    }

    @Test("enforceOnWriteOnly skips the rule for reads even when authorization is set")
    func writeOnlyRuleSkippedOnRead() {
        let rule = FAARule(
            protectedPathPrefix: "/Secrets",
            enforceOnWriteOnly: true,
            requiresAuthorization: true
        )
        let decision = decideTranslatedRules(
            rules: [rule], path: "/Secrets/file.txt", subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "ABCDE12345", signingID: "com.example.app"),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .read
        )
        guard case .noRuleApplies = decision else {
            Issue.record("expected .noRuleApplies, got \(decision)"); return
        }
    }

    @Test("a directory move over two rules that need Touch ID requires a session for each rule")
    func directoryMoveOverTwoAuthorizationRulesRequiresBothSessions() {
        let first = FAARule(protectedPathPrefix: "/Users/me/Project/First", requiresAuthorization: true, authorizationSessionDuration: 300)
        let second = FAARule(protectedPathPrefix: "/Users/me/Project/Second", requiresAuthorization: true, authorizationSessionDuration: 600)

        let decision = decideTranslatedRules(
            rules: [first, second],
            path: "/Users/me/Project",
            secondaryPath: "/private/tmp/Project",
            reach: .subtree,
            subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "ABCDE12345", signingID: "com.example.app"),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .write
        )

        #expect(decision.authorizationSessions == [
            AuthorizationSessionRequirement(rulePrefix: "/Users/me/Project/First", sessionDuration: 300),
            AuthorizationSessionRequirement(rulePrefix: "/Users/me/Project/Second", sessionDuration: 600),
        ])
    }

    @Test("a decision for one rule that needs Touch ID requires one session")
    func singleAuthorizationRuleRequiresOneSession() {
        let rule = FAARule(protectedPathPrefix: "/Secrets", requiresAuthorization: true, authorizationSessionDuration: 300)
        let decision = decideTranslatedRules(
            rules: [rule], path: "/Secrets/file.txt", subject: PolicySubject(
                process: ProcessFacts(processPath: "/Apps/Example", teamID: "ABCDE12345", signingID: "com.example.app"),
                ancestors: { [] }, responsibleProcess: { .unknown }, responsibleAncestors: { [] }
            ),
            accessKind: .write
        )

        #expect(decision.authorizationSessions == [AuthorizationSessionRequirement(rulePrefix: "/Secrets", sessionDuration: 300)])
    }

    @Test("a decision that does not need Touch ID requires no session")
    func allowedDecisionRequiresNoSession() {
        #expect(PolicyDecision.noRuleApplies.authorizationSessions.isEmpty)
    }
}
