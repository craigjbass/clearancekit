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
            "list_event_log",
            "list_rules",
            "add_rule",
            "update_rule",
            "remove_rule",
            "list_presets",
        ])
    }

    @Test("a name outside the list is not a tool")
    func unknownNameIsNotATool() {
        #expect(MCPToolName(rawValue: "add_allowlist_entry") == nil)
    }
}
