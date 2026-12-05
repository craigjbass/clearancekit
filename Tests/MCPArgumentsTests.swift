//
//  MCPArgumentsTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("MCP arguments")
struct MCPArgumentsTests {
    @Test("absent arguments resolve to an empty argument set")
    func absentArgumentsAreEmpty() throws {
        let resolution = MCPArguments.resolve(params: .object(["name": .string("list_rules")]))

        #expect(resolution == .arguments(MCPArguments([:])))
    }

    @Test("arguments that are not an object are refused")
    func nonObjectArgumentsAreRefused() {
        let resolution = MCPArguments.resolve(params: .object(["arguments": .array([])]))

        #expect(resolution == .notAnObject(received: "array"))
    }

    @Test("a present id that is not a UUID is refused")
    func malformedIDIsRefused() {
        let arguments = MCPArguments(["id": .string("not-a-uuid")])

        #expect(throws: MCPToolFailure.malformedUUID(.id, received: "not-a-uuid")) {
            try arguments.optionalUUID(.id)
        }
    }

    @Test("an absent optional id is nil")
    func absentOptionalIDIsNil() throws {
        #expect(try MCPArguments([:]).optionalUUID(.id) == nil)
    }

    @Test("an absent required id is a missing parameter")
    func absentRequiredIDIsMissing() {
        #expect(throws: MCPToolFailure.missingParameter(.id)) {
            try MCPArguments([:]).requiredUUID(.id)
        }
    }

    @Test("a boolean parameter sent as a string is refused")
    func stringBooleanIsRefused() {
        let arguments = MCPArguments(["enforce_on_write_only": .string("true")])

        #expect(throws: MCPToolFailure.wrongParameterType(.enforceOnWriteOnly, expected: .boolean, received: "string")) {
            try arguments.optionalBool(.enforceOnWriteOnly)
        }
    }

    @Test("an integer parameter sent as a string is refused")
    func stringIntegerIsRefused() {
        let arguments = MCPArguments(["limit": .string("10")])

        #expect(throws: MCPToolFailure.wrongParameterType(.limit, expected: .integer, received: "string")) {
            try arguments.optionalInt(.limit)
        }
    }

    @Test("a signature list sent as a JSON string is decoded")
    func signatureListAsJSONStringIsDecoded() throws {
        let arguments = MCPArguments(["allowed_signatures": .string("[\"TEAM1:com.example.app\"]")])

        #expect(try arguments.requiredSignatures(.allowedSignatures) == [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")])
    }

    @Test("a signature list string that is not JSON is refused")
    func signatureListStringThatIsNotJSONIsRefused() {
        let arguments = MCPArguments(["allowed_signatures": .string("TEAM1:com.example.app")])

        #expect(throws: MCPToolFailure.arrayStringNotJSON(.allowedSignatures)) {
            try arguments.requiredSignatures(.allowedSignatures)
        }
    }

    @Test("a signature list string that is JSON but not an array is refused")
    func signatureListStringThatIsNotAnArrayIsRefused() {
        let arguments = MCPArguments(["allowed_signatures": .string("{}")])

        #expect(throws: MCPToolFailure.wrongParameterType(.allowedSignatures, expected: .array, received: "object")) {
            try arguments.requiredSignatures(.allowedSignatures)
        }
    }

    @Test("a signature entry that is not a string is refused")
    func nonStringSignatureEntryIsRefused() {
        let arguments = MCPArguments(["allowed_signatures": .array([.int(1)])])

        #expect(throws: MCPToolFailure.wrongArrayElementType(.allowedSignatures, received: "int")) {
            try arguments.requiredSignatures(.allowedSignatures)
        }
    }

    @Test("a signature entry without a colon is refused")
    func signatureWithoutColonIsRefused() {
        let arguments = MCPArguments(["allowed_signatures": .array([.string("com.example.app")])])

        #expect(throws: MCPToolFailure.malformedSignature(.allowedSignatures, entry: "com.example.app")) {
            try arguments.requiredSignatures(.allowedSignatures)
        }
    }

    @Test("an absent required signature list is a missing parameter")
    func absentRequiredSignaturesIsMissing() {
        #expect(throws: MCPToolFailure.missingParameter(.allowedSignatures)) {
            try MCPArguments([:]).requiredSignatures(.allowedSignatures)
        }
    }

    @Test("an unknown double_star_parent_matching value is refused")
    func unknownDoubleStarParentMatchingIsRefused() {
        let arguments = MCPArguments(["double_star_parent_matching": .string("sometimes")])

        #expect(throws: MCPToolFailure.unknownDoubleStarParentMatching(received: "sometimes")) {
            try arguments.optionalDoubleStarParentMatching()
        }
    }

    @Test("acknowledge_allow_risk sent as a string is refused")
    func stringAllowRiskAcknowledgementIsRefused() {
        let arguments = MCPArguments(["acknowledge_allow_risk": .string("true")])

        #expect(throws: MCPToolFailure.wrongParameterType(.acknowledgeAllowRisk, expected: .boolean, received: "string")) {
            try arguments.allowRiskAcknowledgement()
        }
    }
}
