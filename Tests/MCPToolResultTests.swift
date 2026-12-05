//
//  MCPToolResultTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("MCP tool results")
struct MCPToolResultTests {
    @Test("a text result carries the text and no error flag")
    func textResultHasNoErrorFlag() {
        let result = MCPToolResult.text("Rule added")

        #expect(result == .object([
            "content": .array([.object(["type": .string("text"), "text": .string("Rule added")])]),
        ]))
    }

    @Test("a failure result sets isError and carries the failure text")
    func failureResultSetsIsError() {
        let failure = MCPToolFailure.missingParameter(.protectedPathPrefix)

        let result = MCPToolResult.failure(failure)

        #expect(result == .object([
            "content": .array([.object(["type": .string("text"), "text": .string(failure.message)])]),
            "isError": .bool(true),
        ]))
    }

    @Test("a write that opfilter did not save says that the change was not saved", arguments: [
        PolicyServiceError.notConnected,
        PolicyServiceError.encodingFailed,
        PolicyServiceError.rejectedByService,
    ])
    func writeNotSavedSaysNotSaved(failure: PolicyServiceError) {
        #expect(MCPToolFailure.writeNotSaved(failure).message.hasPrefix("The change was not saved."))
    }

    @Test("a transport failure tells the agent to check the rule list")
    func transportFailureTellsAgentToCheck() {
        let message = MCPToolFailure.writeNotSaved(.transportFailure).message

        #expect(message.contains("may or may not be saved"))
        #expect(message.contains("list_rules"))
    }

    @Test("a limit outside the range names the allowed range and the value")
    func limitOutOfRangeText() {
        #expect(MCPToolFailure.limitOutOfRange(requested: -1).message == "Invalid parameter limit: must be between 1 and 1000, got -1.")
    }
}
