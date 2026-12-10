//
//  MCPRuleChangeTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private let ruleID = UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!
private let allowTeamOneApp = "process.signature in ['TEAM1:com.example.app'] ? ALLOW : DENY"

private func ruleJSON(id: UUID = ruleID, evaluate: String = allowTeamOneApp, extraTopLevel: String = "") -> String {
    "{\"id\": \"\(id.uuidString)\", \"title\": \"Secrets\", \"applies\": {\"path\": \"/Users/*/Secrets\"}, \"evaluate\": \"\(evaluate)\"\(extraTopLevel)}"
}

private func secretsRule(evaluation: String) -> CELRuleDefinition {
    CELRuleDefinition(
        id: ruleID,
        title: "Secrets",
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/*/Secrets",
        appliesCondition: nil,
        evaluation: evaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    )
}

private let storedUserRule = secretsRule(evaluation: "DENY")

private let failingTestCase = """
, "tests": [{"name": "unknown app", "event": {"path": "/Users/a/Secrets/key", "access": "READ", "operation": "open"}, "process": {"path": "/Applications/Other.app/Contents/MacOS/Other", "teamID": "TEAM9", "signingID": "com.example.other"}, "expect": "ALLOW"}]
"""

@Suite("MCP rule changes")
struct MCPRuleChangeTests {
    @Test("add_rule accepts CEL JSON")
    func addAcceptsCELJSON() throws {
        let arguments = MCPArguments(["rule": .string(ruleJSON())])

        let definition = try mcpRuleToAdd(arguments)

        #expect(definition == secretsRule(evaluation: allowTeamOneApp))
    }

    @Test("add_rule rejects the old field parameters")
    func addRejectsOldFieldParameters() {
        let arguments = MCPArguments([
            "protected_path_prefix": .string("/Users/*/Secrets"),
            "allowed_signatures": .array([.string("TEAM1:com.example.app")]),
        ])

        #expect(throws: MCPToolFailure.unknownParameter("allowed_signatures", accepted: [.rule, .acknowledgeAllowRisk])) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("add_rule refuses an old field parameter sent next to the rule")
    func addRejectsOldFieldNextToRule() {
        let arguments = MCPArguments([
            "rule": .string(ruleJSON()),
            "protected_path_prefix": .string("/Users/*/Secrets"),
        ])

        #expect(throws: MCPToolFailure.unknownParameter("protected_path_prefix", accepted: [.rule, .acknowledgeAllowRisk])) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("the unknown parameter refusal names the parameter and the accepted parameters")
    func unknownParameterText() {
        let message = MCPToolFailure.unknownParameter("protected_path_prefix", accepted: [.rule, .acknowledgeAllowRisk]).message

        #expect(message == "Unknown parameter: protected_path_prefix. This tool takes only: rule, acknowledge_allow_risk.")
    }

    @Test("add_rule without a rule is a missing parameter")
    func addWithoutRuleIsMissing() {
        #expect(throws: MCPToolFailure.missingParameter(.rule)) {
            try mcpRuleToAdd(MCPArguments([:]))
        }
    }

    @Test("add_rule refuses a rule sent as an object, not as JSON text")
    func addRefusesRuleObject() {
        let arguments = MCPArguments(["rule": .object(["id": .string(ruleID.uuidString)])])

        #expect(throws: MCPToolFailure.wrongParameterType(.rule, expected: .string, received: "object")) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("add_rule refuses rule JSON that the editor also refuses")
    func addRefusesInvalidJSON() {
        let arguments = MCPArguments(["rule": .string(ruleJSON(extraTopLevel: ", \"protected_path_prefix\": \"/x\""))])

        #expect(throws: MCPToolFailure.invalidRuleJSON(.unknownKey(path: "protected_path_prefix"))) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("the invalid rule JSON refusal uses the editor text")
    func invalidRuleJSONText() {
        let message = MCPToolFailure.invalidRuleJSON(.unknownKey(path: "protected_path_prefix")).message

        #expect(message == "The rule was not saved. The rule JSON is not valid: protected_path_prefix: this key is not part of a rule.")
    }

    @Test("add_rule refuses a rule whose test cases fail")
    func addRefusesFailingTests() {
        let arguments = MCPArguments(["rule": .string(ruleJSON(extraTopLevel: failingTestCase))])

        #expect(throws: MCPToolFailure.ruleTestsFailed(["unknown app: expected ALLOW, got DENY."])) {
            try mcpRuleToAdd(arguments)
        }
    }

    @Test("the failed test refusal lists each failed test case")
    func failedTestsText() {
        let message = MCPToolFailure.ruleTestsFailed(["unknown app: expected ALLOW, got DENY."]).message

        #expect(message == "The rule was not saved. These test cases in the rule failed: unknown app: expected ALLOW, got DENY.")
    }

    @Test("update_rule on a user CEL rule returns the new definition")
    func updateUserRule() throws {
        let arguments = MCPArguments(["rule": .string(ruleJSON())])

        let updated = try mcpRuleToUpdate(arguments, userRules: [storedUserRule])

        #expect(updated == secretsRule(evaluation: allowTeamOneApp))
    }

    @Test("update_rule rejects the old field parameters")
    func updateRejectsOldFieldParameters() {
        let arguments = MCPArguments([
            "id": .string(ruleID.uuidString),
            "allowed_signatures": .array([]),
        ])

        #expect(throws: MCPToolFailure.unknownParameter("allowed_signatures", accepted: [.rule, .acknowledgeAllowRisk])) {
            try mcpRuleToUpdate(arguments, userRules: [storedUserRule])
        }
    }

    @Test("each save failure from the system extension has its own text", arguments: [
        (CELRuleSaveFailure.duplicateID, "The rule was not saved. A rule with this ID already exists. Use a new UUID for the id, or call update_rule to change a user rule."),
        (.ruleNotFound, "The rule was not saved. The rule no longer exists. Call list_rules to see the current rules."),
        (.invalidPayload, "The rule was not saved. The system extension could not read the rule."),
        (.notConfigured, "The rule was not saved. The system extension is still starting. Try again in a moment."),
        (.reservedRuleID, "This ID belongs to a built-in rule."),
        (.rejected(field: "evaluate", message: "unknown name"), "The rule was not saved. The system extension could not compile the rule. evaluate: unknown name"),
    ])
    func saveFailureText(failure: CELRuleSaveFailure, expected: String) {
        #expect(MCPToolFailure.ruleNotSaved(failure).message == expected)
    }
}
