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

    func optionalSignature(_ parameter: MCPParameter) throws -> ProcessSignature? {
        guard let entry = try optionalString(parameter) else { return nil }
        return try signature(parameter, from: entry)
    }

    /// A tool that takes a fixed set of parameters refuses any other name,
    /// so a parameter from an older tool version is not ignored without a word.
    func requireOnly(_ accepted: [MCPParameter]) throws {
        let acceptedNames = Set(accepted.map(\.rawValue))
        guard let unknown = values.keys.sorted().first(where: { !acceptedNames.contains($0) }) else { return }
        throw MCPToolFailure.unknownParameter(unknown, accepted: accepted)
    }

    func allowRiskAcknowledgement() throws -> AllowRiskAcknowledgement {
        try optionalBool(.acknowledgeAllowRisk) == true ? .acknowledged : .notAcknowledged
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
