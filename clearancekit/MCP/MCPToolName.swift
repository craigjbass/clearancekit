//
//  MCPToolName.swift
//  clearancekit
//
//  The compiled-in list of tools that the MCP server exposes. A new tool
//  needs a new case here and a change to MCPToolNameTests.
//
//  Kept out of MCP on purpose, because each one lets a model widen who may
//  bypass protection: the global allowlist, the ancestor allowlist, jail
//  rules, managed policy, feature flags and authorization sessions.
//
//  The quiet list tools are exposed only when the user turns on the Setup
//  toggle for them (MCPToolAvailability). The toggle is off by default, and
//  MCP cannot change it. A quiet entry stops the deny notification for a
//  process, so an agent could use the tools to hide its own denies. opfilter
//  still denies and logs the access.
//

enum MCPToolName: String, CaseIterable {
    case listEvents  = "list_events"
    case listRules   = "list_rules"
    case addRule     = "add_rule"
    case updateRule  = "update_rule"
    case removeRule  = "remove_rule"
    case listPresets = "list_presets"
    case listQuietEntries = "list_quiet_entries"
    case addQuietEntry    = "add_quiet_entry"
    case removeQuietEntry = "remove_quiet_entry"
}
