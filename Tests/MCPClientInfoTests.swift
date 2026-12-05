//
//  MCPClientInfoTests.swift
//  clearancekitTests
//

import Testing

@Suite("MCP initialize clientInfo")
struct MCPClientInfoTests {
    @Test("a clientInfo with a name and a version is read")
    func clientInfoIsRead() {
        let params = JSONValue.object(["clientInfo": .object(["name": .string("Claude Code"), "version": .string("2.1.0")])])

        #expect(MCPClientInfo.resolve(params: params) == .client(MCPClientInfo(name: "Claude Code", version: "2.1.0")))
    }

    @Test("a clientInfo without a name is refused")
    func missingNameIsRefused() {
        let params = JSONValue.object(["clientInfo": .object(["version": .string("2.1.0")])])

        #expect(MCPClientInfo.resolve(params: params) == .missing(.name))
    }

    @Test("a clientInfo with an empty name is refused")
    func emptyNameIsRefused() {
        let params = JSONValue.object(["clientInfo": .object(["name": .string(""), "version": .string("2.1.0")])])

        #expect(MCPClientInfo.resolve(params: params) == .missing(.name))
    }

    @Test("a clientInfo without a version is refused")
    func missingVersionIsRefused() {
        let params = JSONValue.object(["clientInfo": .object(["name": .string("Claude Code")])])

        #expect(MCPClientInfo.resolve(params: params) == .missing(.version))
    }

    @Test("initialize without clientInfo is refused")
    func missingClientInfoIsRefused() {
        #expect(MCPClientInfo.resolve(params: nil) == .missing(.name))
    }
}
