//
//  MCPToolResult.swift
//  clearancekit
//
//  Builds the `tools/call` result object that MCP sends back to the agent.
//

enum MCPToolResult {
    static func text(_ body: String) -> JSONValue {
        .object(["content": content(body)])
    }

    static func failure(_ failure: MCPToolFailure) -> JSONValue {
        .object(["content": content(failure.message), "isError": .bool(true)])
    }

    private static func content(_ body: String) -> JSONValue {
        .array([.object(["type": .string("text"), "text": .string(body)])])
    }
}
