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
            .events(.listEvents), .events(.listEventLog), .rules(.listRules), .rules(.addRule), .rules(.updateRule), .rules(.removeRule), .presets(.listPresets),
        ])
    }

    @Test("tools/list leaves out the quiet list tools before opfilter pushes the setting")
    func listedToolsBeforePush() {
        #expect(MCPToolName.listed(quietListTools: nil) == [
            .events(.listEvents), .events(.listEventLog), .rules(.listRules), .rules(.addRule), .rules(.updateRule), .rules(.removeRule), .presets(.listPresets),
        ])
    }

    @Test("tools/list has every tool when the Setup toggle is on")
    func listedToolsWhenEnabled() {
        #expect(MCPToolName.listed(quietListTools: .enabled) == [
            .events(.listEvents), .events(.listEventLog), .rules(.listRules), .rules(.addRule), .rules(.updateRule), .rules(.removeRule), .presets(.listPresets),
            .quietList(.listQuietEntries), .quietList(.addQuietEntry), .quietList(.removeQuietEntry),
        ])
    }

    @Test("a quiet list tool call is refused when the Setup toggle is off", arguments: [
        MCPToolName.quietList(.listQuietEntries), .quietList(.addQuietEntry), .quietList(.removeQuietEntry),
    ])
    func quietListToolRefusedWhenDisabled(tool: MCPToolName) {
        #expect(tool.availability(quietListTools: .disabled) == .quietListToolsDisabled)
        #expect(tool.availability(quietListTools: nil) == .quietListToolsDisabled)
    }

    @Test("a quiet list tool call is available when the Setup toggle is on", arguments: [
        MCPToolName.quietList(.listQuietEntries), .quietList(.addQuietEntry), .quietList(.removeQuietEntry),
    ])
    func quietListToolAvailableWhenEnabled(tool: MCPToolName) {
        #expect(tool.availability(quietListTools: .enabled) == .available)
    }

    @Test("a rule tool call does not depend on the Setup toggle", arguments: [
        MCPToolName.events(.listEvents), .events(.listEventLog), .rules(.listRules), .rules(.addRule), .rules(.updateRule), .rules(.removeRule), .presets(.listPresets),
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
