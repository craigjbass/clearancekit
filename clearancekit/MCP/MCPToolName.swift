//
//  MCPToolName.swift
//  clearancekit
//
//  The compiled-in list of tools that the MCP server exposes. A new tool
//  needs a new case here and a change to MCPToolNameTests.
//
//  Kept out of MCP on purpose, because each one lets a model widen who may
//  bypass protection: the global allowlist, the ancestor allowlist, jail
//  rules, managed policy, the quiet list, feature flags and authorization
//  sessions.
//

enum MCPToolName: String, CaseIterable {
    case listEvents   = "list_events"
    case listEventLog = "list_event_log"
    case listRules    = "list_rules"
    case addRule     = "add_rule"
    case updateRule  = "update_rule"
    case removeRule  = "remove_rule"
    case listPresets = "list_presets"
}
