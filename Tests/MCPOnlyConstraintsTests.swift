//
//  MCPOnlyConstraintsTests.swift
//  clearancekitTests
//
//  One test group for each MCP-only constraint listed in MCPRuleChange.swift.
//  Touch ID at `initialize` is in MCPSessionStore, which is outside the test target.
//

import Testing
import Foundation

private let userRule = FAARule(
    protectedPathPrefix: "/Users/*/Secrets",
    allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
)

private let spotlightIndexer = JSONValue.string("apple:com.apple.mdworker_shared")

@Suite("MCP-only constraints")
struct MCPOnlyConstraintsTests {

    // MARK: - Allow-risk acknowledgement by parameter

    @Test("add_rule refuses a risky rule without acknowledge_allow_risk")
    func addRefusesRiskWithoutFlag() {
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "allowed_signatures": .array([spotlightIndexer]),
        ])

        #expect(throws: MCPToolFailure.allowRiskNotAcknowledged(.spotlightIndexer)) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("add_rule accepts a risky rule with acknowledge_allow_risk")
    func addAcceptsRiskWithFlag() throws {
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "allowed_signatures": .array([spotlightIndexer]),
            "acknowledge_allow_risk": .bool(true),
        ])

        let rule = try mcpRuleToAdd(arguments)

        #expect(rule.allowedSignatures == [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mdworker_shared")])
    }

    @Test("update_rule refuses a risky rule without acknowledge_allow_risk")
    func updateRefusesRiskWithoutFlag() {
        let arguments = MCPArguments([
            "id": .string(userRule.id.uuidString),
            "allowed_signatures": .array([spotlightIndexer]),
        ])

        #expect(throws: MCPToolFailure.allowRiskNotAcknowledged(.spotlightIndexer)) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    // MARK: - Wildcard responsible process checks are refused

    @Test("add_rule refuses a wildcard responsible_process_checks entry")
    func addRefusesWildcardCheck() {
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "responsible_process_checks": .array([.string("apple:*")]),
            "acknowledge_allow_risk": .bool(true),
        ])

        #expect(throws: MCPToolFailure.wildcardResponsibleProcessCheck(ProcessSignature(teamID: appleTeamID, signingID: "*"))) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("update_rule refuses a wildcard responsible_process_checks entry")
    func updateRefusesWildcardCheck() {
        let arguments = MCPArguments([
            "id": .string(userRule.id.uuidString),
            "allowed_signatures": .array([]),
            "responsible_process_checks": .array([.string("*:*")]),
            "acknowledge_allow_risk": .bool(true),
        ])

        #expect(throws: MCPToolFailure.wildcardResponsibleProcessCheck(ProcessSignature(teamID: "*", signingID: "*"))) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    // MARK: - Update and remove only on user rules

    @Test("update_rule refuses a rule that is not a user rule")
    func updateRefusesNonUserRule() {
        let baselineRule = faaPolicy[0]
        let arguments = MCPArguments([
            "id": .string(baselineRule.id.uuidString),
            "allowed_signatures": .array([]),
        ])

        #expect(throws: MCPToolFailure.userRuleNotFound(baselineRule.id)) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    @Test("remove_rule refuses a rule that is not a user rule")
    func removeRefusesNonUserRule() {
        let baselineRule = faaPolicy[0]
        let arguments = MCPArguments(["id": .string(baselineRule.id.uuidString)])

        #expect(throws: MCPToolFailure.userRuleNotFound(baselineRule.id)) {
            try mcpRuleToRemove(arguments, userRules: [userRule])
        }
    }

    @Test("remove_rule returns the user rule with the given id")
    func removeReturnsUserRule() throws {
        let arguments = MCPArguments(["id": .string(userRule.id.uuidString)])

        #expect(try mcpRuleToRemove(arguments, userRules: [userRule]) == userRule)
    }

    // MARK: - An empty team ID becomes the Apple team ID

    @Test("a signature with an empty team ID gets the Apple team ID")
    func emptyTeamIDBecomesApple() throws {
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "allowed_signatures": .array([.string(":com.apple.finder")]),
        ])

        let rule = try mcpRuleToAdd(arguments)

        #expect(rule.allowedSignatures == [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.finder")])
    }

    // MARK: - update_rule replaces the whole signature list

    @Test("update_rule replaces the stored signatures with the given list")
    func updateReplacesSignatures() throws {
        let arguments = MCPArguments([
            "id": .string(userRule.id.uuidString),
            "allowed_signatures": .array([.string("TEAM2:com.example.other")]),
        ])

        let updated = try mcpRuleToUpdate(arguments, userRules: [userRule])

        #expect(updated.allowedSignatures == [ProcessSignature(teamID: "TEAM2", signingID: "com.example.other")])
    }

    @Test("update_rule without allowed_signatures is refused and does not clear the list")
    func updateWithoutSignaturesIsRefused() {
        let arguments = MCPArguments([
            "id": .string(userRule.id.uuidString),
            "enforce_on_write_only": .bool(true),
        ])

        #expect(throws: MCPToolFailure.missingParameter(.allowedSignatures)) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    // MARK: - add_rule id

    @Test("add_rule refuses an id that is not a UUID")
    func addRefusesMalformedID() {
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "id": .string("1234"),
        ])

        #expect(throws: MCPToolFailure.malformedUUID(.id, received: "1234")) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("add_rule keeps a given id")
    func addKeepsGivenID() throws {
        let id = UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "id": .string(id.uuidString),
        ])

        #expect(try mcpRuleToAdd(arguments).id == id)
    }
}
