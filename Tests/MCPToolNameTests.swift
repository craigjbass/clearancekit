//
//  MCPToolNameTests.swift
//  clearancekitTests
//

import Testing

@Suite("MCPToolName")
struct MCPToolNameTests {

    @Test("the MCP server exposes exactly these tools")
    func exposedToolSetIsPinned() {
        #expect(Set(MCPToolName.allCases.map(\.rawValue)) == [
            "list_events",
            "list_rules",
            "add_rule",
            "update_rule",
            "remove_rule",
            "list_presets",
            "list_quiet_entries",
            "add_quiet_entry",
            "remove_quiet_entry",
        ])
    }

    @Test("a name outside the list is not a tool")
    func unknownNameIsNotATool() {
        #expect(MCPToolName(rawValue: "add_allowlist_entry") == nil)
    }
}
