//
//  PolicyExportDocumentTests.swift
//  clearancekit
//

import Testing
import Foundation

@Suite("PolicyExportDocument")
struct PolicyExportDocumentTests {

    private let exportTime = Date(timeIntervalSince1970: 1_767_225_600)

    private let sampleLegacyRule = FAARule(
        protectedPathPrefix: "/Users/*/Documents",
        source: .user,
        allowedProcessPaths: ["/usr/bin/example"],
        allowedSignatures: [ProcessSignature(teamID: "AAABBBCCC", signingID: "com.example.app")],
        allowedAncestorProcessPaths: [],
        allowedAncestorSignatures: []
    )

    private var sampleRule: CELRuleDefinition {
        FAARuleTranslator.definition(for: sampleLegacyRule)
    }

    private func isolatedRule(path: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(uuidString: "00000000-0000-0000-0000-0000000000AA")!,
            title: "Sample",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: path,
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: 300,
            tests: []
        )
    }

    @Test("round-trip encode and decode preserves rules")
    func roundTripPreservesRules() throws {
        let document = PolicyExportDocument(rules: [sampleRule], exportedAt: exportTime)
        let data = try PolicyExportDocument.encode(document)
        let decoded = try PolicyExportDocument.decode(from: data)

        #expect(decoded.schemaVersion == 2)
        #expect(decoded.rules == [sampleRule])
    }

    @Test("encodes to valid JSON")
    func encodesToValidJSON() throws {
        let document = PolicyExportDocument(rules: [sampleRule], exportedAt: exportTime)
        let data = try PolicyExportDocument.encode(document)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]

        #expect(json != nil)
        #expect(json?["schemaVersion"] as? Int == 2)
        #expect(json?["exportedAt"] != nil)
        #expect((json?["rules"] as? [[String: Any]])?.count == 1)
    }

    @Test("version 2 keys are pinned")
    func version2KeysArePinned() throws {
        let document = PolicyExportDocument(rules: [isolatedRule(path: "/tmp/pinned")], exportedAt: exportTime)
        let data = try PolicyExportDocument.encode(document)
        let json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let rules = try #require(json["rules"] as? [[String: Any]])

        #expect(Set(json.keys) == ["schemaVersion", "exportedAt", "rules"])
        #expect(Set(rules[0].keys) == [
            "id", "title", "ruleDescription", "mitreTechniqueIDs", "appliesPath",
            "evaluation", "authorizationSessionDuration",
        ])
    }

    @Test("version 2 stop-at-double-star mode is written under its key")
    func version2StopAtDoubleStarKey() throws {
        let rule = CELRuleDefinition(
            id: UUID(uuidString: "00000000-0000-0000-0000-0000000000AB")!,
            title: "Sample", ruleDescription: "", mitreTechniqueIDs: [],
            appliesPath: "/tmp/**", appliesCondition: "true", evaluation: "DENY",
            authorizationSessionDuration: 300, doubleStarParentMatching: .stopAtDoubleStar, tests: []
        )
        let data = try PolicyExportDocument.encode(PolicyExportDocument(rules: [rule], exportedAt: exportTime))
        let json = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let rules = try #require(json["rules"] as? [[String: Any]])

        #expect(rules[0]["doubleStarParentMatching"] as? String == "stop_at_double_star")
        #expect(rules[0]["appliesCondition"] as? String == "true")
    }

    @Test("version 1 document imports as CEL definitions")
    func version1DocumentImportsAsCELDefinitions() throws {
        let legacyDocument = LegacyDocument(schemaVersion: 1, exportedAt: exportTime, rules: [sampleLegacyRule])
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(legacyDocument)

        let decoded = try PolicyExportDocument.decode(from: data)

        #expect(decoded.rules == [FAARuleTranslator.definition(for: sampleLegacyRule)])
    }

    @Test("a version 2 rule with an empty or white-space title is a reported decode error", arguments: ["", "  "])
    func version2EmptyTitleIsReported(title: String) throws {
        let rule = CELRuleDefinition(
            id: UUID(uuidString: "00000000-0000-0000-0000-0000000000AC")!,
            title: title, ruleDescription: "", mitreTechniqueIDs: [],
            appliesPath: "/tmp/untitled", appliesCondition: nil, evaluation: "DENY",
            authorizationSessionDuration: 300, tests: []
        )
        let data = try PolicyExportDocument.encode(PolicyExportDocument(rules: [rule], exportedAt: exportTime))

        #expect(throws: PolicyExportDecodeError.emptyRuleTitle(rule.id)) {
            try PolicyExportDocument.decode(from: data)
        }
    }

    @Test("the empty title error names the rule")
    func emptyTitleErrorText() {
        let id = UUID(uuidString: "00000000-0000-0000-0000-0000000000AC")!

        #expect(PolicyExportDecodeError.emptyRuleTitle(id).errorDescription
            == "The rule 00000000-0000-0000-0000-0000000000AC has no title. Each rule needs a title.")
    }

    @Test("an unknown schema version is a reported decode error")
    func unknownSchemaVersionIsReported() {
        let futureDocument = Data(#"{"schemaVersion":3,"exportedAt":"2026-01-01T00:00:00Z","rules":[]}"#.utf8)
        #expect(throws: PolicyExportDecodeError.unsupportedSchemaVersion(3)) {
            try PolicyExportDocument.decode(from: futureDocument)
        }
    }

    @Test("encodes the export time that the caller passes in")
    func encodesTheGivenExportTime() throws {
        let document = PolicyExportDocument(rules: [], exportedAt: Date(timeIntervalSince1970: 1_767_225_600))
        let data = try PolicyExportDocument.encode(document)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]

        #expect(json?["exportedAt"] as? String == "2026-01-01T00:00:00Z")
    }

    @Test("decode fails when exportedAt is absent")
    func decodeFailsWithoutExportedAt() {
        let documentWithoutExportTime = Data(#"{"schemaVersion":2,"rules":[]}"#.utf8)
        #expect(throws: DecodingError.self) {
            try PolicyExportDocument.decode(from: documentWithoutExportTime)
        }
    }

    @Test("decode fails for malformed JSON")
    func decodeFailsForMalformedJSON() {
        let badData = Data("not json".utf8)
        #expect(throws: (any Error).self) {
            try PolicyExportDocument.decode(from: badData)
        }
    }

    @Test("empty rules list round-trips correctly")
    func emptyRulesRoundTrip() throws {
        let document = PolicyExportDocument(rules: [], exportedAt: exportTime)
        let data = try PolicyExportDocument.encode(document)
        let decoded = try PolicyExportDocument.decode(from: data)

        #expect(decoded.rules.isEmpty)
    }

    @Test("version 1 document without enforceOnWriteOnly imports")
    func version1WithoutEnforceOnWriteOnlyImports() throws {
        let legacyJSON = """
        {
            "schemaVersion": 1,
            "exportedAt": "2026-01-01T00:00:00Z",
            "rules": [
                {
                    "id": "00000000-0000-0000-0000-000000000001",
                    "protectedPathPrefix": "/legacy",
                    "source": "user",
                    "allowedProcessPaths": [],
                    "allowedSignatures": [],
                    "allowedAncestorProcessPaths": [],
                    "allowedAncestorSignatures": []
                }
            ]
        }
        """
        let decoded = try PolicyExportDocument.decode(from: Data(legacyJSON.utf8))

        #expect(decoded.rules.count == 1)
        #expect(decoded.rules[0].appliesPath == "/legacy")
    }

    private struct LegacyDocument: Encodable {
        let schemaVersion: Int
        let exportedAt: Date
        let rules: [FAARule]
    }
}
