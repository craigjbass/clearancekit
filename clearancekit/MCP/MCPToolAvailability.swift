//
//  MCPToolAvailability.swift
//  clearancekit
//
//  Decides which MCP tools the server lists and runs, from the Setup toggle
//  for the quiet list tools.
//

enum MCPToolAvailability: Equatable {
    case available
    case quietListToolsDisabled
}

private enum MCPToolGroup {
    case rules
    case quietList
}

extension MCPToolName {
    static func listed(quietListTools: MCPQuietListToolsAccess?) -> [MCPToolName] {
        allCases.filter { $0.availability(quietListTools: quietListTools) == .available }
    }

    /// `nil` means opfilter has not pushed the setting yet, so the quiet list
    /// tools stay off until it does.
    func availability(quietListTools: MCPQuietListToolsAccess?) -> MCPToolAvailability {
        switch (group, quietListTools) {
        case (.rules, _):
            return .available
        case (.quietList, .enabled):
            return .available
        case (.quietList, .disabled), (.quietList, nil):
            return .quietListToolsDisabled
        }
    }

    private var group: MCPToolGroup {
        switch self {
        case .listEvents, .listRules, .addRule, .updateRule, .removeRule, .listPresets:
            return .rules
        case .listQuietEntries, .addQuietEntry, .removeQuietEntry:
            return .quietList
        }
    }
}
