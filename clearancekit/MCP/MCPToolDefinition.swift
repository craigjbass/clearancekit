//
//  MCPToolDefinition.swift
//  clearancekit
//
//  Builds the `tools/list` entry that describes one MCP tool and its input
//  schema.
//

typealias MCPToolInputParameter = (type: String, description: String, required: Bool)

enum MCPToolDefinition {
    static func json(
        name: MCPToolName,
        description: String,
        parameters: [String: MCPToolInputParameter]
    ) -> JSONValue {
        .object([
            "name": .string(name.rawValue),
            "description": .string(description),
            "inputSchema": inputSchema(parameters),
        ])
    }

    private static func inputSchema(_ parameters: [String: MCPToolInputParameter]) -> JSONValue {
        var schema: [String: JSONValue] = ["type": .string("object"), "properties": .object(parameters.mapValues { propertySchema($0) })]
        let required = requiredParameterNames(parameters)
        if !required.isEmpty { schema["required"] = .array(required) }
        return .object(schema)
    }

    private static func propertySchema(_ parameter: MCPToolInputParameter) -> JSONValue {
        var property: [String: JSONValue] = ["type": .string(parameter.type), "description": .string(parameter.description)]
        if parameter.type == "array" { property["items"] = .object(["type": .string("string")]) }
        return .object(property)
    }

    private static func requiredParameterNames(_ parameters: [String: MCPToolInputParameter]) -> [JSONValue] {
        parameters.compactMap { name, parameter in parameter.required ? .string(name) : nil }
    }
}
