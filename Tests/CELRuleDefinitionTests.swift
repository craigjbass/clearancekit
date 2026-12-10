import Foundation
import Testing

@Suite("CEL rule definition")
struct CELRuleDefinitionTests {
    private static let ruleID = UUID(uuidString: "0B7D2C55-4F0E-4B8A-9F43-7E0C3C9F61A2")!
    private static let sessionDuration: TimeInterval = 120
    private static let definitionJSONWithoutTests = #"{"appliesCondition":"access == WRITE","appliesPath":"\/etc\/pam.d","authorizationSessionDuration":120,"evaluation":"process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY","id":"0B7D2C55-4F0E-4B8A-9F43-7E0C3C9F61A2","mitreTechniqueIDs":["T1556.003"],"ruleDescription":"Only installers write PAM files.","title":"Protect PAM configuration"}"#

    private static let installerWritesPAM = CELRuleTestCase(
        name: "installer writes PAM",
        event: CELRuleTestEvent(path: "/etc/pam.d/sudo", access: .write, operation: .open),
        process: CELRuleTestProcess(
            path: "/usr/sbin/installer",
            teamID: "",
            signingID: "com.apple.installer",
            ancestors: [CELRuleTestAncestor(path: "/sbin/launchd", teamID: "", signingID: "com.apple.xpc.launchd")]
        ),
        responsible: CELRuleTestProcess(
            path: "/Applications/Installer.app/Contents/MacOS/Installer",
            teamID: "",
            signingID: "com.apple.Installer",
            ancestors: []
        ),
        expected: .requireAuthorization
    )
    private static let definitionJSONWithTests = #"{"appliesCondition":"access == WRITE","appliesPath":"\/etc\/pam.d","authorizationSessionDuration":120,"evaluation":"process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY","id":"0B7D2C55-4F0E-4B8A-9F43-7E0C3C9F61A2","mitreTechniqueIDs":["T1556.003"],"ruleDescription":"Only installers write PAM files.","tests":[{"event":{"access":"write","operation":"open","path":"\/etc\/pam.d\/sudo"},"expected":"requireAuthorization","name":"installer writes PAM","process":{"ancestors":[{"path":"\/sbin\/launchd","signingID":"com.apple.xpc.launchd","teamID":""}],"path":"\/usr\/sbin\/installer","signingID":"com.apple.installer","teamID":""},"responsible":{"ancestors":[],"path":"\/Applications\/Installer.app\/Contents\/MacOS\/Installer","signingID":"com.apple.Installer","teamID":""}}],"title":"Protect PAM configuration"}"#

    private func sortedKeysJSON(_ definition: CELRuleDefinition) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: try encoder.encode(definition), as: UTF8.self)
    }

    private func definition(tests: [CELRuleTestCase] = []) throws -> CELRuleDefinition {
        CELRuleDefinition(
            id: Self.ruleID,
            title: "Protect PAM configuration",
            ruleDescription: "Only installers write PAM files.",
            mitreTechniqueIDs: [try #require(MITRETechniqueID("T1556.003"))],
            appliesPath: "/etc/pam.d",
            appliesCondition: "access == WRITE",
            evaluation: "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY",
            authorizationSessionDuration: Self.sessionDuration,
            tests: tests
        )
    }

    private func definitionJSON(doubleStarKey: String) -> String {
        #"{"id":"6B1F2C1E-3F0A-4C55-9D51-2A0C9E8B7A11","title":"t","ruleDescription":"","mitreTechniqueIDs":[],"appliesPath":"/tmp/a","evaluation":"DENY","authorizationSessionDuration":300"# + doubleStarKey + "}"
    }

    private func definition(doubleStar: DoubleStarParentMatching) -> CELRuleDefinition {
        CELRuleDefinition(
            id: Self.ruleID,
            title: "t",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/tmp/**",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: Self.sessionDuration,
            doubleStarParentMatching: doubleStar,
            tests: []
        )
    }

    @Test("a definition stored before the field decodes as all nested directories")
    func decodesMissingDoubleStarKey() throws {
        let decoded = try JSONDecoder().decode(CELRuleDefinition.self, from: Data(definitionJSON(doubleStarKey: "").utf8))
        #expect(decoded.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("an all-nested definition encodes with no double-star key")
    func encodesNoKeyForDefault() throws {
        let text = try sortedKeysJSON(definition(doubleStar: .allNestedDirectories))
        #expect(!text.contains("doubleStarParentMatching"))
    }

    @Test("a stop-at-double-star definition round-trips")
    func roundTripsStopAtDoubleStar() throws {
        let original = definition(doubleStar: .stopAtDoubleStar)
        let text = try sortedKeysJSON(original)
        let decoded = try JSONDecoder().decode(CELRuleDefinition.self, from: Data(text.utf8))
        #expect(text.contains(#""doubleStarParentMatching":"stop_at_double_star""#))
        #expect(decoded.doubleStarParentMatching == .stopAtDoubleStar)
    }

    @Test("compatibility mode is on only for a double-star path in stop-at mode")
    func compatibilityMode() {
        #expect(definition(doubleStar: .stopAtDoubleStar).usesDoubleStarCompatibilityMode)
        #expect(!definition(doubleStar: .allNestedDirectories).usesDoubleStarCompatibilityMode)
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
        let original = try definition(tests: [Self.installerWritesPAM])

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
        let json = try sortedKeysJSON(try definition())

        #expect(json == Self.definitionJSONWithoutTests)
    }

    @Test("a definition with test cases encodes the pinned keys and values")
    func definitionWithTestCasesEncodesPinnedJSON() throws {
        let json = try sortedKeysJSON(try definition(tests: [Self.installerWritesPAM]))

        #expect(json == Self.definitionJSONWithTests)
    }

    @Test("a stored definition without a tests key decodes with no test cases")
    func storedDefinitionWithoutTestsKeyDecodesWithNoTestCases() throws {
        let decoded = try JSONDecoder().decode(CELRuleDefinition.self, from: Data(Self.definitionJSONWithoutTests.utf8))

        #expect(decoded.tests == [])
    }

    @Test("a test process without an ancestors key decodes with no ancestors")
    func testProcessWithoutAncestorsKeyDecodesWithNoAncestors() throws {
        let stored = Data(#"{"path":"\/usr\/sbin\/installer","signingID":"com.apple.installer","teamID":""}"#.utf8)

        let decoded = try JSONDecoder().decode(CELRuleTestProcess.self, from: stored)

        #expect(decoded.ancestors == [])
    }

    @Test("each test outcome encodes as its pinned string", arguments: [
        (CELRuleTestOutcome.allow, #""allow""#),
        (CELRuleTestOutcome.deny, #""deny""#),
        (CELRuleTestOutcome.requireAuthorization, #""requireAuthorization""#),
        (CELRuleTestOutcome.notApplicable, #""notApplicable""#),
    ])
    func testOutcomeEncodesAsPinnedString(outcome: CELRuleTestOutcome, expectedJSON: String) throws {
        let json = String(decoding: try JSONEncoder().encode(outcome), as: UTF8.self)

        #expect(json == expectedJSON)
    }

    @Test("each test access encodes as its pinned string", arguments: [
        (CELRuleTestAccess.read, #""read""#),
        (CELRuleTestAccess.write, #""write""#),
    ])
    func testAccessEncodesAsPinnedString(access: CELRuleTestAccess, expectedJSON: String) throws {
        let json = String(decoding: try JSONEncoder().encode(access), as: UTF8.self)

        #expect(json == expectedJSON)
    }

    @Test("a definition with an applies condition issue keeps its test cases")
    func appliesConditionIssueKeepsTestCases() throws {
        let original = try definition(tests: [Self.installerWritesPAM])

        let withIssue = original.withAppliesConditionIssue(.notText)

        #expect(withIssue.tests == [Self.installerWritesPAM])
    }

    @Test("a locked down definition keeps its test cases")
    func lockedDownKeepsTestCases() throws {
        let original = try definition(tests: [Self.installerWritesPAM])

        let lockedDown = original.lockedDown

        #expect(lockedDown.tests == [Self.installerWritesPAM])
    }

    @Test("an empty tests array is not encoded")
    func emptyTestsArrayIsNotEncoded() throws {
        let json = try sortedKeysJSON(try definition())

        #expect(!json.contains("\"tests\""))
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
