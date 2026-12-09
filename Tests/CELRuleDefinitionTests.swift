import Foundation
import Testing

@Suite("CEL rule definition")
struct CELRuleDefinitionTests {
    private static let ruleID = UUID(uuidString: "0B7D2C55-4F0E-4B8A-9F43-7E0C3C9F61A2")!
    private static let sessionDuration: TimeInterval = 120
    private static let definitionJSONWithoutTests = #"{"appliesCondition":"access == WRITE","appliesPath":"\/etc\/pam.d","authorizationSessionDuration":120,"evaluation":"process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY","id":"0B7D2C55-4F0E-4B8A-9F43-7E0C3C9F61A2","mitreTechniqueIDs":["T1556.003"],"ruleDescription":"Only installers write PAM files.","title":"Protect PAM configuration"}"#

    private func definition() throws -> CELRuleDefinition {
        CELRuleDefinition(
            id: Self.ruleID,
            title: "Protect PAM configuration",
            ruleDescription: "Only installers write PAM files.",
            mitreTechniqueIDs: [try #require(MITRETechniqueID("T1556.003"))],
            appliesPath: "/etc/pam.d",
            appliesCondition: "access == WRITE",
            evaluation: "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY",
            authorizationSessionDuration: Self.sessionDuration
        )
    }

    @Test("MITRE IDs accept T1556 and T1556.003", arguments: ["T1556", "T1556.003"])
    func mitreIDsAcceptValidText(identifier: String) {
        #expect(MITRETechniqueID(identifier)?.identifier == identifier)
    }

    @Test("MITRE IDs reject malformed text", arguments: ["t1556", "T155", "T1556.03", "T1556.0031", "T1556.", ""])
    func mitreIDsRejectMalformedText(identifier: String) {
        #expect(MITRETechniqueID(identifier) == nil)
    }

    @Test("internal Codable round trip keeps every field")
    func codableRoundTripKeepsEveryField() throws {
        let original = try definition()

        let encoded = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(CELRuleDefinition.self, from: encoded)

        #expect(decoded == original)
    }

    @Test("internal coding keys differ from the user-facing JSON names")
    func internalCodingKeysUseSwiftPropertyNames() throws {
        let encoded = try JSONEncoder().encode(try definition())

        let object = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])

        #expect(object.keys.sorted() == [
            "appliesCondition", "appliesPath", "authorizationSessionDuration", "evaluation",
            "id", "mitreTechniqueIDs", "ruleDescription", "title",
        ])
    }

    @Test("a definition with no test cases encodes the same JSON as before the tests field")
    func definitionWithoutTestCasesEncodesPinnedJSON() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        let json = String(decoding: try encoder.encode(try definition()), as: UTF8.self)

        #expect(json == Self.definitionJSONWithoutTests)
    }

    @Test("decoding an invalid MITRE ID throws")
    func decodingInvalidMITREIDThrows() {
        let malformed = Data(#"["T155"]"#.utf8)

        #expect {
            try JSONDecoder().decode([MITRETechniqueID].self, from: malformed)
        } throws: { error in
            guard case DecodingError.dataCorrupted = error else { return false }
            return true
        }
    }
}
