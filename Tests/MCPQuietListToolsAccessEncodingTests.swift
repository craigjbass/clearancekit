//
//  MCPQuietListToolsAccessEncodingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("MCP quiet list tools access wire encoding")
struct MCPQuietListToolsAccessEncodingTests {
    private func encoded<Value: Encodable>(_ value: Value) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return String(data: try! encoder.encode(value), encoding: .utf8)!
    }

    @Test("access and change outcome encode as strings")
    func accessAndOutcomeEncodeAsStrings() {
        #expect(encoded([MCPQuietListToolsAccess.disabled, .enabled]) == #"["disabled","enabled"]"#)
        #expect(encoded([MCPQuietListToolsChangeOutcome.applied, .serviceNotConfigured, .malformedRequest]) == #"["applied","serviceNotConfigured","malformedRequest"]"#)
    }
}
