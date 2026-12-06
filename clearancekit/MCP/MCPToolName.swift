//
//  MCPToolName.swift
//  clearancekit
//
//  The compiled-in list of tools that the MCP server exposes, grouped by
//  area. A new tool needs a new case in its area enum and a change to
//  MCPToolNameTests. A new area needs a case here, in allCases and in
//  rawValue, and a case in the area dispatch of MCPDispatcher.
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

enum MCPToolName: Hashable {
    case events(MCPEventToolName)
    case rules(MCPRuleToolName)
    case presets(MCPPresetToolName)
    case quietList(MCPQuietListToolName)
}

enum MCPEventToolName: String, CaseIterable {
    case listEvents   = "list_events"
    case listEventLog = "list_event_log"
}

enum MCPRuleToolName: String, CaseIterable {
    case listRules  = "list_rules"
    case addRule    = "add_rule"
    case updateRule = "update_rule"
    case removeRule = "remove_rule"
}

enum MCPPresetToolName: String, CaseIterable {
    case listPresets = "list_presets"
}

enum MCPQuietListToolName: String, CaseIterable {
    case listQuietEntries = "list_quiet_entries"
    case addQuietEntry    = "add_quiet_entry"
    case removeQuietEntry = "remove_quiet_entry"
}

extension MCPToolName: CaseIterable {
    static var allCases: [MCPToolName] {
        MCPEventToolName.allCases.map(MCPToolName.events)
            + MCPRuleToolName.allCases.map(MCPToolName.rules)
            + MCPPresetToolName.allCases.map(MCPToolName.presets)
            + MCPQuietListToolName.allCases.map(MCPToolName.quietList)
    }
}

extension MCPToolName: RawRepresentable {
    init?(rawValue: String) {
        guard let tool = Self.allCases.first(where: { $0.rawValue == rawValue }) else { return nil }
        self = tool
    }

    var rawValue: String {
        switch self {
        case .events(let tool):    return tool.rawValue
        case .rules(let tool):     return tool.rawValue
        case .presets(let tool):   return tool.rawValue
        case .quietList(let tool): return tool.rawValue
        }
    }
}
