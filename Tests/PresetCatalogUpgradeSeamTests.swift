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

    @Test("each catalog rule differs from its frozen previous definition")
    func catalogRulesDifferFromPreviousDefinitions() {
        for rule in Self.catalogRules {
            #expect(previousPresetRuleDefinitions[rule.id] != rule, "\(rule.id)")
        }
    }
}
