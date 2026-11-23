//
//  MCPToolAvailabilityTests.swift
//  clearancekitTests
//

import Testing

@Suite("MCP tool availability")
struct MCPToolAvailabilityTests {

    @Test("tools/list leaves out the quiet list tools when the Setup toggle is off")
    func listedToolsWhenDisabled() {
        #expect(MCPToolName.listed(quietListTools: .disabled) == [
            .listEvents, .listRules, .addRule, .updateRule, .removeRule, .listPresets,
        ])
    }

    @Test("tools/list leaves out the quiet list tools before opfilter pushes the setting")
    func listedToolsBeforePush() {
        #expect(MCPToolName.listed(quietListTools: nil) == [
            .listEvents, .listRules, .addRule, .updateRule, .removeRule, .listPresets,
        ])
    }

    @Test("tools/list has every tool when the Setup toggle is on")
    func listedToolsWhenEnabled() {
        #expect(MCPToolName.listed(quietListTools: .enabled) == [
            .listEvents, .listRules, .addRule, .updateRule, .removeRule, .listPresets,
            .listQuietEntries, .addQuietEntry, .removeQuietEntry,
        ])
    }

    @Test("a quiet list tool call is refused when the Setup toggle is off", arguments: [
        MCPToolName.listQuietEntries, .addQuietEntry, .removeQuietEntry,
    ])
    func quietListToolRefusedWhenDisabled(tool: MCPToolName) {
        #expect(tool.availability(quietListTools: .disabled) == .quietListToolsDisabled)
        #expect(tool.availability(quietListTools: nil) == .quietListToolsDisabled)
    }

    @Test("a quiet list tool call is available when the Setup toggle is on", arguments: [
        MCPToolName.listQuietEntries, .addQuietEntry, .removeQuietEntry,
    ])
    func quietListToolAvailableWhenEnabled(tool: MCPToolName) {
        #expect(tool.availability(quietListTools: .enabled) == .available)
    }

    @Test("a rule tool call does not depend on the Setup toggle", arguments: [
        MCPToolName.listEvents, .listRules, .addRule, .updateRule, .removeRule, .listPresets,
    ])
    func ruleToolAlwaysAvailable(tool: MCPToolName) {
        #expect(tool.availability(quietListTools: .disabled) == .available)
        #expect(tool.availability(quietListTools: nil) == .available)
        #expect(tool.availability(quietListTools: .enabled) == .available)
    }

    @Test("the refusal tells the agent that the user turns the tools on in Setup")
    func refusalText() {
        #expect(MCPToolFailure.quietListToolsDisabled.message == "The quiet list tools are turned off. Only the user can turn them on, in ClearanceKit Setup.")
    }
}
