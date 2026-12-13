import Foundation
import Testing

@Suite("Preset catalog upgrade seam")
struct PresetCatalogUpgradeSeamTests {
    private static let catalogRules = builtInPresetCatalog.flatMap(\.rules)

    @Test("each catalog rule survives a JSON encode and decode unchanged")
    func catalogRulesSurviveJSONRoundTrip() throws {
        for rule in Self.catalogRules {
            let encoded = try JSONEncoder().encode(rule)
            let decoded = try JSONDecoder().decode(CELRuleDefinition.self, from: encoded)

            #expect(decoded == rule, "\(rule.id)")
        }
    }

    @Test("each catalog rule differs from its translated-v1 version")
    func catalogRulesDifferFromTranslatedV1Version() {
        #expect(Self.catalogRules.count == 48)
        for rule in Self.catalogRules {
            let frozenVersions = previousPresetRuleDefinitions[rule.id] ?? []
            #expect(frozenVersions.count == 2, "\(rule.id)")
            #expect(frozenVersions.first != rule, "\(rule.id)")
        }
    }

    @Test("each of the 41 rules that are not Safari or Mail rules differs from its catalog-v1 version")
    func otherRulesDifferFromCatalogV1Version() {
        let otherRules = Self.catalogRules.filter { !PresetWebKitBranchRules.ruleIDs.contains($0.id) }
        #expect(otherRules.count == 41)
        for rule in otherRules {
            #expect(previousPresetRuleDefinitions[rule.id]?.last != rule, "\(rule.id)")
        }
    }

    @Test("each of the 7 Safari and Mail rules equals its catalog-v1 version")
    func webKitBranchRulesEqualCatalogV1Version() {
        let webKitBranchRules = Self.catalogRules.filter { PresetWebKitBranchRules.ruleIDs.contains($0.id) }
        #expect(webKitBranchRules.count == 7)
        for rule in webKitBranchRules {
            #expect(previousPresetRuleDefinitions[rule.id]?.last == rule, "\(rule.id)")
        }
    }
}
