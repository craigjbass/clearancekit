//
//  MCPArguments.swift
//  clearancekit
//
//  Reads typed values from the `arguments` object of an MCP `tools/call`.
//

import Foundation

enum MCPArgumentsResolution: Equatable {
    case arguments(MCPArguments)
    case notAnObject(received: String)
}

struct MCPArguments: Equatable {
    private let values: [String: JSONValue]

    init(_ values: [String: JSONValue]) {
        self.values = values
    }

    /// The MCP specification makes `arguments` optional, so an absent value is an empty argument set.
    static func resolve(params: JSONValue?) -> MCPArgumentsResolution {
        guard let arguments = params?["arguments"] else { return .arguments(MCPArguments([:])) }
        guard let object = arguments.objectValue else { return .notAnObject(received: arguments.typeName) }
        return .arguments(MCPArguments(object))
    }

    func optionalString(_ parameter: MCPParameter) throws -> String? {
        guard let value = values[parameter.rawValue] else { return nil }
        guard let string = value.stringValue else {
            throw MCPToolFailure.wrongParameterType(parameter, expected: .string, received: value.typeName)
        }
        return string
    }

    func requiredNonEmptyString(_ parameter: MCPParameter) throws -> String {
        guard let string = try optionalString(parameter), !string.isEmpty else {
            throw MCPToolFailure.missingParameter(parameter)
        }
        return string
    }

    func optionalInt(_ parameter: MCPParameter) throws -> Int? {
        guard let value = values[parameter.rawValue] else { return nil }
        guard let integer = value.intValue else {
            throw MCPToolFailure.wrongParameterType(parameter, expected: .integer, received: value.typeName)
        }
        return integer
    }

    func optionalBool(_ parameter: MCPParameter) throws -> Bool? {
        guard let value = values[parameter.rawValue] else { return nil }
        guard let boolean = value.boolValue else {
            throw MCPToolFailure.wrongParameterType(parameter, expected: .boolean, received: value.typeName)
        }
        return boolean
    }

    func optionalUUID(_ parameter: MCPParameter) throws -> UUID? {
        guard let string = try optionalString(parameter) else { return nil }
        guard let uuid = UUID(uuidString: string) else {
            throw MCPToolFailure.malformedUUID(parameter, received: string)
        }
        return uuid
    }

    func requiredUUID(_ parameter: MCPParameter) throws -> UUID {
        guard let uuid = try optionalUUID(parameter) else {
            throw MCPToolFailure.missingParameter(parameter)
        }
        return uuid
    }

    func optionalSignatures(_ parameter: MCPParameter) throws -> [ProcessSignature]? {
        guard let value = values[parameter.rawValue] else { return nil }
        return try resolveArray(parameter, from: value).map { try signature(parameter, from: $0) }
    }

    func requiredSignatures(_ parameter: MCPParameter) throws -> [ProcessSignature] {
        guard let signatures = try optionalSignatures(parameter) else {
            throw MCPToolFailure.missingParameter(parameter)
        }
        return signatures
    }

    func optionalSignature(_ parameter: MCPParameter) throws -> ProcessSignature? {
        guard let entry = try optionalString(parameter) else { return nil }
        return try signature(parameter, from: entry)
    }

    func optionalDoubleStarParentMatching() throws -> DoubleStarParentMatching? {
        guard let name = try optionalString(.doubleStarParentMatching) else { return nil }
        guard let matching = DoubleStarParentMatching(rawValue: name) else {
            throw MCPToolFailure.unknownDoubleStarParentMatching(received: name)
        }
        return matching
    }

    func allowRiskAcknowledgement() throws -> AllowRiskAcknowledgement {
        try optionalBool(.acknowledgeAllowRisk) == true ? .acknowledged : .notAcknowledged
    }

    /// Some MCP clients send an array parameter as a JSON-encoded string instead of a native array.
    private func resolveArray(_ parameter: MCPParameter, from value: JSONValue) throws -> [JSONValue] {
        if let array = value.arrayValue { return array }
        guard let encoded = value.stringValue else {
            throw MCPToolFailure.wrongParameterType(parameter, expected: .array, received: value.typeName)
        }
        let decoded: JSONValue
        do {
            decoded = try JSONDecoder().decode(JSONValue.self, from: Data(encoded.utf8))
        } catch is DecodingError {
            throw MCPToolFailure.arrayStringNotJSON(parameter)
        }
        guard let array = decoded.arrayValue else {
            throw MCPToolFailure.wrongParameterType(parameter, expected: .array, received: decoded.typeName)
        }
        return array
    }

    private func signature(_ parameter: MCPParameter, from item: JSONValue) throws -> ProcessSignature {
        guard let entry = item.stringValue else {
            throw MCPToolFailure.wrongArrayElementType(parameter, received: item.typeName)
        }
        return try signature(parameter, from: entry)
    }

    private func signature(_ parameter: MCPParameter, from entry: String) throws -> ProcessSignature {
        guard let colonIndex = entry.firstIndex(of: ":") else {
            throw MCPToolFailure.malformedSignature(parameter, entry: entry)
        }
        let teamID = String(entry[entry.startIndex..<colonIndex])
        let signingID = String(entry[entry.index(after: colonIndex)...])
        guard !signingID.isEmpty else {
            throw MCPToolFailure.malformedSignature(parameter, entry: entry)
        }
        return ProcessSignature(teamID: teamID.isEmpty ? appleTeamID : teamID, signingID: signingID)
    }
}
