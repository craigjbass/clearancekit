//
//  MCPRuleTools.swift
//  clearancekit
//
//  The MCP tools that read and change CEL rules: list_rules, add_rule,
//  update_rule and remove_rule.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runRuleTool(_ tool: MCPRuleToolName, arguments: MCPArguments) async throws -> JSONValue {
        switch tool {
        case .listRules:  return try listRules(arguments)
        case .addRule:    return try await addRule(arguments)
        case .updateRule: return try await updateRule(arguments)
        case .removeRule: return try await removeRule(arguments)
        }
    }

    func ruleToolDefinition(for tool: MCPRuleToolName) -> JSONValue {
        switch tool {
        case .listRules:
            return MCPToolDefinition.json(
                name: .rules(.listRules),
                description: "List the active rules: built-in, managed (MDM) and user rules. Each rule is CEL rule JSON, the same format that add_rule and update_rule take and the ClearanceKit rule editor shows.",
                parameters: [
                    "limit": (type: "integer", description: "Max rules to return (default 200, maximum 1000)", required: false)
                ]
            )
        case .addRule:
            return MCPToolDefinition.json(
                name: .rules(.addRule),
                description: "Add a new user rule. Requires Touch ID. The rule is CEL rule JSON, the format that list_rules returns and the ClearanceKit rule editor shows. Write a new UUID in id. The rule's test cases must pass, or the rule is not saved.",
                parameters: [
                    "rule":                   (type: "string",  description: Self.ruleParameterDescription, required: true),
                    "acknowledge_allow_risk": (type: "boolean", description: Self.allowRiskParameterDescription, required: false)
                ]
            )
        case .updateRule:
            return MCPToolDefinition.json(
                name: .rules(.updateRule),
                description: "Replace a user rule with the given CEL rule JSON. Requires Touch ID. The id in the JSON selects the user rule; built-in and managed rules cannot be changed. Pass the complete rule: fields that are not in the JSON get their default values. The rule's test cases must pass, or the rule is not saved.",
                parameters: [
                    "rule":                   (type: "string",  description: Self.ruleParameterDescription, required: true),
                    "acknowledge_allow_risk": (type: "boolean", description: Self.allowRiskParameterDescription, required: false)
                ]
            )
        case .removeRule:
            return MCPToolDefinition.json(
                name: .rules(.removeRule),
                description: "Remove a user rule by ID. Requires Touch ID.",
                parameters: [
                    "id": (type: "string", description: "UUID of the user rule to remove", required: true)
                ]
            )
        }
    }

    // MARK: - list_rules

    @MainActor
    private func listRules(_ arguments: MCPArguments) throws -> JSONValue {
        let limit = try resolvedListLimit(arguments)
        let lists = try mcpReceivedRuleLists(policyStore.readRuleLists())
        let rules = policyStore.builtinRules.map { MCPListedRule(source: .builtIn, definition: $0) }
            + lists.managedRules.map { MCPListedRule(source: .managed, definition: $0) }
            + lists.userRules.map { MCPListedRule(source: .user, definition: $0) }
        return MCPToolResult.text(mcpRuleList(rules, limit: limit))
    }

    // MARK: - add_rule

    @MainActor
    private func addRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let definition = try mcpRuleToAdd(arguments)
        try await policyStore.add(definition)
        return MCPToolResult.text("Rule added: \(definition.id.uuidString) (\(definition.title), \(definition.appliesPath))")
    }

    // MARK: - update_rule

    @MainActor
    private func updateRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let lists = try mcpReceivedRuleLists(policyStore.readRuleLists())
        let definition = try mcpRuleToUpdate(arguments, userRules: lists.userRules)
        switch try await policyStore.update(definition) {
        case .updated:
            return MCPToolResult.text("Rule updated: \(definition.id.uuidString) (\(definition.title), \(definition.appliesPath))")
        case .ruleNotFound:
            throw MCPToolFailure.userRuleNotFound(definition.id)
        case .ruleListUnavailable(let reason):
            throw MCPToolFailure.ruleListUnavailable(reason)
        }
    }

    // MARK: - remove_rule

    @MainActor
    private func removeRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let lists = try mcpReceivedRuleLists(policyStore.readRuleLists())
        let rule = try mcpRuleToRemove(arguments, userRules: lists.userRules)
        try await policyStore.remove(rule)
        return MCPToolResult.text("Rule removed: \(rule.id.uuidString) (\(rule.appliesPath))")
    }

    // MARK: - Parameter descriptions

    private static let ruleParameterDescription = "The rule as CEL rule JSON text, for example {\"id\": \"<new UUID>\", \"title\": \"Protect Mail\", \"applies\": {\"path\": \"/Users/*/Library/Mail\"}, \"evaluate\": \"process.signature in ['apple:com.apple.mail'] ? ALLOW : DENY\"}. Send the JSON as a string, not as an object. Call list_rules to see more examples."

    private static let allowRiskParameterDescription = "Set to true only when the user accepts the risk of this rule. The risk is a Spotlight indexer (com.apple.mdworker, com.apple.mdworker_shared, com.apple.mds, com.apple.mdsync, or a wildcard that covers them), which lets any account read the protected files with mdimport, or a WebKit service (com.apple.WebKit.Networking, com.apple.WebKit.WebContent, com.apple.WebKit.GPU and the com.apple.WebKit.WebContent variants) allowed without a responsible process check, which lets any app that shows web content read the protected files, or a responsible process check outside Apple's WebKit services, which lets any process that the responsible app starts use this rule's access, or a signing ID allowed from any team, or more process identities than the risk check can test. Without this flag such a rule is refused and not saved."
}
