//
//  ClearanceKitMobileconfigExporterTests.swift
//  clearancekit
//

import Testing
import Foundation

@Suite("ClearanceKitMobileconfigExporter")
struct ClearanceKitMobileconfigExporterTests {

    private func exportedSettings(rules: [CELRuleDefinition]) throws -> [String: Any] {
        let data = try ClearanceKitMobileconfigExporter.export(
            rules: rules, protections: [], jailRules: [], allowlistEntries: []
        )
        let profile = try #require(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
        let payloads = try #require(profile["PayloadContent"] as? [[String: Any]])
        let domains = try #require(payloads[0]["PayloadContent"] as? [String: Any])
        let domain = try #require(domains[XPCConstants.managedPreferencesDomain] as? [String: Any])
        let forced = try #require(domain["Forced"] as? [[String: Any]])
        return try #require(forced[0]["mcx_preference_settings"] as? [String: Any])
    }

    private let plainRule = CELRuleDefinition(
        id: UUID(uuidString: "6F1E0B4C-3A52-4C1B-9F0E-0A8C5D2B7E11")!,
        title: "Protect notes",
        ruleDescription: "Keeps notes private",
        mitreTechniqueIDs: [MITRETechniqueID("T1005")!],
        appliesPath: "/Users/*/Notes",
        appliesCondition: "event.type == WRITE",
        evaluation: "process.signature in [\"TEAM1:com.example.a\"] ? ALLOW : (DENY)",
        authorizationSessionDuration: 120,
        tests: []
    )

    private let doubleStarRule = CELRuleDefinition(
        id: UUID(uuidString: "0D3C8E52-7B14-4E6A-8C27-4F1A9B6D3C22")!,
        title: "Protect tree",
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/*/**",
        appliesCondition: nil,
        evaluation: "DENY",
        authorizationSessionDuration: 300,
        doubleStarParentMatching: .stopAtDoubleStar,
        tests: []
    )

    @Test("rules are written under the CELRules key and not FAAPolicy")
    func rulesUseCELRulesKey() throws {
        let settings = try exportedSettings(rules: [plainRule])

        #expect(settings["CELRules"] != nil)
        #expect(settings["FAAPolicy"] == nil)
    }

    @Test("no rules writes no CELRules key")
    func noRulesWritesNoKey() throws {
        let settings = try exportedSettings(rules: [])

        #expect(settings["CELRules"] == nil)
    }

    @Test("a rule dictionary has exactly the keys the managed parser reads")
    func ruleDictionaryKeysArePinned() throws {
        let settings = try exportedSettings(rules: [plainRule, doubleStarRule])
        let dictionaries = try #require(settings["CELRules"] as? [[String: Any]])

        #expect(Set(dictionaries[0].keys) == [
            "ID", "Title", "Description", "MITRE", "AppliesPath", "AppliesWhen", "Evaluate", "AuthorizationSessionSeconds",
        ])
        #expect(Set(dictionaries[1].keys) == [
            "ID", "Title", "AppliesPath", "Evaluate", "AuthorizationSessionSeconds", "DoubleStarParentMatching",
        ])
        #expect(dictionaries[1]["DoubleStarParentMatching"] as? String == "stop_at_double_star")
    }

    @Test("the managed parser reads each exported rule back to the same definition")
    func exportedRulesRoundTripThroughTheManagedParser() throws {
        let settings = try exportedSettings(rules: [plainRule, doubleStarRule])
        let dictionaries = try #require(settings["CELRules"] as? [[String: Any]])

        let parsed = dictionaries.compactMap(parseManagedCELRule)

        #expect(parsed == [plainRule, doubleStarRule])
    }
}
