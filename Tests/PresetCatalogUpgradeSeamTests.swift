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

    private static let safariRuleIDs: Set<UUID> = [
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000001")!,
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000002")!,
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000003")!,
        UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!,
    ]

    @Test("each catalog rule differs from its translated-v1 version")
    func catalogRulesDifferFromTranslatedV1Version() {
        #expect(Self.catalogRules.count == 48)
        for rule in Self.catalogRules {
            let frozenVersions = previousPresetRuleDefinitions[rule.id] ?? []
            #expect(frozenVersions.count == 2, "\(rule.id)")
            #expect(frozenVersions.first != rule, "\(rule.id)")
        }
    }

    @Test("each of the 44 rules that are not Safari rules differs from its catalog-v1 version")
    func otherRulesDifferFromCatalogV1Version() {
        let otherRules = Self.catalogRules.filter { !Self.safariRuleIDs.contains($0.id) }
        #expect(otherRules.count == 44)
        for rule in otherRules {
            #expect(previousPresetRuleDefinitions[rule.id]?.last != rule, "\(rule.id)")
        }
    }

    @Test("each of the 4 Safari rules equals its catalog-v1 version")
    func safariRulesEqualCatalogV1Version() {
        let safariRules = Self.catalogRules.filter { Self.safariRuleIDs.contains($0.id) }
        #expect(safariRules.count == 4)
        for rule in safariRules {
            #expect(previousPresetRuleDefinitions[rule.id]?.last == rule, "\(rule.id)")
        }
    }
}
