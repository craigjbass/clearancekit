//
//  MCPToolDefinitionTests.swift
//  clearancekitTests
//

import Testing

@Suite("MCP tool definitions")
struct MCPToolDefinitionTests {
    @Test("a tool with no parameters has an empty properties object and no required list")
    func toolWithNoParametersHasNoRequiredList() {
        let definition = MCPToolDefinition.json(
            name: .presets(.listPresets),
            description: "List presets.",
            parameters: [:]
        )

        #expect(definition == .object([
            "name": .string("list_presets"),
            "description": .string("List presets."),
            "inputSchema": .object([
                "type": .string("object"),
                "properties": .object([:]),
            ]),
        ]))
    }

    @Test("an array parameter has string items and a required parameter is in the required list")
    func arrayParameterHasStringItems() {
        let definition = MCPToolDefinition.json(
            name: .rules(.updateRule),
            description: "Update a rule.",
            parameters: [
                "allowed_signatures": (type: "array", description: "Signatures", required: true),
            ]
        )

        #expect(definition == .object([
            "name": .string("update_rule"),
            "description": .string("Update a rule."),
            "inputSchema": .object([
                "type": .string("object"),
                "properties": .object([
                    "allowed_signatures": .object([
                        "type": .string("array"),
                        "description": .string("Signatures"),
                        "items": .object(["type": .string("string")]),
                    ]),
                ]),
                "required": .array([.string("allowed_signatures")]),
            ]),
        ]))
    }

    @Test("only required parameters are in the required list")
    func onlyRequiredParametersAreRequired() {
        let definition = MCPToolDefinition.json(
            name: .rules(.addRule),
            description: "Add a rule.",
            parameters: [
                "protected_path_prefix": (type: "string", description: "Path", required: true),
                "id": (type: "string", description: "UUID", required: true),
                "enforce_on_write_only": (type: "boolean", description: "Writes only", required: false),
            ]
        )

        let required = definition["inputSchema"]?["required"]?.arrayValue?.compactMap(\.stringValue)
        #expect(Set(required ?? []) == ["protected_path_prefix", "id"])
        #expect(required?.count == 2)
        #expect(definition["inputSchema"]?["properties"]?["enforce_on_write_only"] == .object([
            "type": .string("boolean"),
            "description": .string("Writes only"),
        ]))
    }
}
