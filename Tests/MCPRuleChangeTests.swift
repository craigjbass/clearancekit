//
//  MCPRuleChangeTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private let customChecks = [ProcessSignature(teamID: "TEAM1", signingID: "com.example.helper")]
private let replacementChecks = [ProcessSignature(teamID: "TEAM2", signingID: "com.example.other")]
private let allowedSignatures = [ProcessSignature(teamID: "TEAM3", signingID: "com.example.app")]

@Suite("MCP rule changes")
struct MCPRuleChangeTests {
    @Test("wildcard responsible_process_checks entries are refused", arguments: [
        ProcessSignature(teamID: "*", signingID: "*"),
        ProcessSignature(teamID: appleTeamID, signingID: "*"),
        ProcessSignature(teamID: "*", signingID: "com.example.helper"),
    ])
    func wildcardChecksAreRefused(check: ProcessSignature) {
        #expect(throws: MCPToolFailure.wildcardResponsibleProcessCheck(check)) {
            try requireNoWildcardResponsibleProcessChecks(customChecks + [check])
        }
    }

    @Test("responsible_process_checks without a wildcard entry are accepted")
    func checksWithoutWildcardAreAccepted() {
        #expect(throws: Never.self) {
            try requireNoWildcardResponsibleProcessChecks(customChecks)
            try requireNoWildcardResponsibleProcessChecks(nil)
        }
    }

    @Test("the wildcard refusal names the entry and the parameter")
    func wildcardRefusalText() {
        let message = MCPToolFailure.wildcardResponsibleProcessCheck(ProcessSignature(teamID: appleTeamID, signingID: "*")).message

        #expect(message == "The rule was not saved. The responsible_process_checks entry \"apple:*\" contains a wildcard. List each process by team ID and signing ID.")
    }

    @Test("add without responsible_process_checks gives the default list")
    func addWithoutChecksGivesDefault() {
        let rule = ruleForMCPAdd(
            id: UUID(), protectedPathPrefix: "/a/secret", allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: nil
        )

        #expect(rule.responsibleProcessChecks == defaultResponsibleProcessChecks)
    }

    @Test("add with a custom list keeps it")
    func addWithCustomList() {
        let rule = ruleForMCPAdd(
            id: UUID(), protectedPathPrefix: "/a/secret", allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: customChecks
        )

        #expect(rule.responsibleProcessChecks == customChecks)
    }

    @Test("add with an empty list keeps it empty")
    func addWithEmptyList() {
        let rule = ruleForMCPAdd(
            id: UUID(), protectedPathPrefix: "/a/secret", allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: []
        )

        #expect(rule.responsibleProcessChecks == [])
    }

    @Test("update without responsible_process_checks keeps the stored list")
    func updateWithoutChecksKeepsStoredList() {
        let existing = FAARule(protectedPathPrefix: "/a/secret", responsibleProcessChecks: customChecks)

        let updated = ruleForMCPUpdate(
            existing: existing, allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: nil
        )

        #expect(updated.responsibleProcessChecks == customChecks)
    }

    @Test("update without responsible_process_checks keeps a stored empty list")
    func updateWithoutChecksKeepsStoredEmptyList() {
        let existing = FAARule(protectedPathPrefix: "/a/secret", responsibleProcessChecks: [])

        let updated = ruleForMCPUpdate(
            existing: existing, allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: nil
        )

        #expect(updated.responsibleProcessChecks == [])
    }

    @Test("update with responsible_process_checks replaces the stored list")
    func updateWithChecksReplacesStoredList() {
        let existing = FAARule(protectedPathPrefix: "/a/secret", responsibleProcessChecks: customChecks)

        let updated = ruleForMCPUpdate(
            existing: existing, allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: replacementChecks
        )

        #expect(updated.responsibleProcessChecks == replacementChecks)
    }

    @Test("update keeps the signing and authorization settings of the stored rule")
    func updateKeepsSigningAndAuthorizationSettings() {
        let authorized = [ProcessSignature(teamID: "TEAM123", signingID: "com.example.authorized")]
        let existing = FAARule(
            protectedPathPrefix: "/a/secret",
            requireValidSigning: true,
            authorizedSignatures: authorized,
            requiresAuthorization: true,
            authorizationSessionDuration: 900
        )

        let updated = ruleForMCPUpdate(
            existing: existing, allowedSignatures: allowedSignatures,
            enforceOnWriteOnly: false, doubleStarParentMatching: .allNestedDirectories,
            responsibleProcessChecks: nil
        )

        #expect(updated.requireValidSigning == true)
        #expect(updated.authorizedSignatures == authorized)
        #expect(updated.requiresAuthorization == true)
        #expect(updated.authorizationSessionDuration == 900)
    }
}
