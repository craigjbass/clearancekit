//
//  MCPOnlyConstraintsTests.swift
//  clearancekitTests
//
//  One test group for each MCP-only constraint listed in MCPRuleChange.swift.
//  Touch ID at `initialize` is in MCPSessionStore, which is outside the test target.
//

import Testing
import Foundation

private let userRuleID = UUID(uuidString: "5904ED5D-5F32-4EBD-8420-0F46016E69EE")!

private let userRule = FAARuleTranslator.definition(for: FAARule(
    id: userRuleID,
    protectedPathPrefix: "/Users/*/Secrets",
    allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
))

private func ruleJSON(id: UUID, evaluate: String) -> String {
    "{\"id\": \"\(id.uuidString)\", \"title\": \"Secrets\", \"applies\": {\"path\": \"/Users/*/Secrets\"}, \"evaluate\": \"\(evaluate)\"}"
}

private let allowsSpotlightIndexer = "process.signature in ['apple:com.apple.mdworker_shared'] ? ALLOW : DENY"

@Suite("MCP-only constraints")
struct MCPOnlyConstraintsTests {

    // MARK: - Allow-risk acknowledgement by parameter

    @Test("add_rule refuses a risky rule without acknowledge_allow_risk")
    func addRefusesRiskWithoutFlag() {
        let arguments = MCPArguments(["rule": .string(ruleJSON(id: UUID(), evaluate: allowsSpotlightIndexer))])

        #expect(throws: MCPToolFailure.allowRiskNotAcknowledged(.spotlightIndexer)) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("add_rule accepts a risky rule with acknowledge_allow_risk")
    func addAcceptsRiskWithFlag() throws {
        let arguments = MCPArguments([
            "rule": .string(ruleJSON(id: UUID(), evaluate: allowsSpotlightIndexer)),
            "acknowledge_allow_risk": .bool(true),
        ])

        #expect(try mcpRuleToAdd(arguments).evaluation == allowsSpotlightIndexer)
    }

    @Test("update_rule refuses a risky rule without acknowledge_allow_risk")
    func updateRefusesRiskWithoutFlag() {
        let arguments = MCPArguments(["rule": .string(ruleJSON(id: userRuleID, evaluate: allowsSpotlightIndexer))])

        #expect(throws: MCPToolFailure.allowRiskNotAcknowledged(.spotlightIndexer)) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    @Test("update_rule accepts a risky rule with acknowledge_allow_risk")
    func updateAcceptsRiskWithFlag() throws {
        let arguments = MCPArguments([
            "rule": .string(ruleJSON(id: userRuleID, evaluate: allowsSpotlightIndexer)),
            "acknowledge_allow_risk": .bool(true),
        ])

        #expect(try mcpRuleToUpdate(arguments, userRules: [userRule]).evaluation == allowsSpotlightIndexer)
    }

    // MARK: - Update and remove only on user rules

    @Test("update_rule refuses a built-in rule")
    func updateRefusesBuiltInRule() {
        let builtInRule = builtinCELRules[0]
        let arguments = MCPArguments(["rule": .string(ruleJSON(id: builtInRule.id, evaluate: "DENY"))])

        #expect(throws: MCPToolFailure.userRuleNotFound(builtInRule.id)) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    @Test("update_rule refuses a managed rule")
    func updateRefusesManagedRule() {
        let managedRuleID = UUID(uuidString: "D52E6555-9976-4F10-8459-173131801494")!
        let arguments = MCPArguments(["rule": .string(ruleJSON(id: managedRuleID, evaluate: "DENY"))])

        #expect(throws: MCPToolFailure.userRuleNotFound(managedRuleID)) {
            try mcpRuleToUpdate(arguments, userRules: [userRule])
        }
    }

    @Test("remove_rule refuses a rule that is not a user rule")
    func removeRefusesNonUserRule() {
        let builtInRule = builtinCELRules[0]
        let arguments = MCPArguments(["id": .string(builtInRule.id.uuidString)])

        #expect(throws: MCPToolFailure.userRuleNotFound(builtInRule.id)) {
            try mcpRuleToRemove(arguments, userRules: [userRule])
        }
    }

    @Test("remove_rule returns the user rule with the given id")
    func removeReturnsUserRule() throws {
        let arguments = MCPArguments(["id": .string(userRuleID.uuidString)])

        #expect(try mcpRuleToRemove(arguments, userRules: [userRule]) == userRule)
    }
}
