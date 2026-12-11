//
//  MCPRuleList.swift
//  clearancekit
//
//  Writes the text of a bounded MCP rule list, with each rule as CEL rule JSON.
//

import Foundation

enum MCPListedRuleSource: Equatable {
    case builtIn
    case managed
    case user

    var label: String {
        switch self {
        case .builtIn: return "built-in rule"
        case .managed: return "managed rule"
        case .user:    return "user rule"
        }
    }
}

struct MCPListedRule: Equatable {
    let source: MCPListedRuleSource
    let definition: CELRuleDefinition
}

func mcpRuleList(_ rules: [MCPListedRule], limit: Int) -> String {
    guard !rules.isEmpty else { return "No rules found." }
    let shown = rules.prefix(limit)
    let header = "Rules: \(rules.count) total, \(shown.count) shown, \(rules.count - shown.count) left out by limit \(limit). Each rule is CEL rule JSON, the format that add_rule and update_rule take."
    let entries = shown.map { "[\($0.source.label)]\n\(mcpRuleJSON($0.definition))" }
    return ([header] + entries).joined(separator: "\n\n")
}

func mcpRuleJSON(_ definition: CELRuleDefinition) -> String {
    switch CELRuleJSONCodec.encode(definition) {
    case .success(let json):
        return json
    case .failure(let error):
        return "Rule \(definition.id.uuidString): \(CELRuleJSONErrorText.encodeFailureMessage(for: error))"
    }
}

/// The rule tools read the rule lists only after they arrive. A list that has
/// not arrived is a declared failure, never an empty list (AR-34, AR-10).
func mcpReceivedRuleLists(_ read: CELRuleListRead) throws -> ReceivedCELRuleLists {
    switch read {
    case .received(let lists):
        return lists
    case .unavailable(let reason):
        throw MCPToolFailure.ruleListUnavailable(reason)
    }
}
