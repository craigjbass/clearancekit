//
//  MCPRuleListTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private func rule(title: String) -> CELRuleDefinition {
    CELRuleDefinition(
        id: UUID(),
        title: title,
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/*/\(title)",
        appliesCondition: nil,
        evaluation: "DENY",
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    )
}

@Suite("MCP rule list")
struct MCPRuleListTests {
    @Test("each rule is listed as the CEL rule JSON that add_rule takes")
    func ruleIsListedAsJSON() throws {
        let definition = rule(title: "Mail")

        let text = mcpRuleList([MCPListedRule(source: .user, definition: definition)], limit: 10)

        let json = try CELRuleJSONCodec.encode(definition).get()
        #expect(text == "Rules: 1 total, 1 shown, 0 left out by limit 10. Each rule is CEL rule JSON, the format that add_rule and update_rule take.\n\n[user rule]\n\(json)")
        #expect(try CELRuleJSONCodec.decode(json).get() == definition)
    }

    @Test("the list is bounded and states the total and the count left out")
    func listIsBounded() {
        let rules = [
            MCPListedRule(source: .builtIn, definition: rule(title: "One")),
            MCPListedRule(source: .managed, definition: rule(title: "Two")),
            MCPListedRule(source: .user, definition: rule(title: "Three")),
        ]

        let text = mcpRuleList(rules, limit: 2)

        #expect(text.hasPrefix("Rules: 3 total, 2 shown, 1 left out by limit 2."))
        #expect(text.contains("[built-in rule]"))
        #expect(text.contains("[managed rule]"))
        #expect(!text.contains("\"Three\""))
    }

    @Test("an empty list says no rules")
    func emptyList() {
        #expect(mcpRuleList([], limit: 10) == "No rules found.")
    }
}
