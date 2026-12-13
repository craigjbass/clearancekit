import Foundation
import Testing

@Suite("Frozen translated preset rules")
struct PresetTranslatedV1Tests {
    private static let repositoryRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static let frozenFile = repositoryRoot.appendingPathComponent("Presets/previous/translated-v1.json")
    private static let catalogV1File = repositoryRoot.appendingPathComponent("Presets/previous/catalog-v1.json")

    private static func decodeFrozenRules(in file: URL = frozenFile) throws -> [CELRuleDefinition] {
        let fileData = try Data(contentsOf: file)
        let items = try #require(try JSONSerialization.jsonObject(with: fileData) as? [Any])
        return try items.map { item in
            let itemData = try JSONSerialization.data(withJSONObject: item)
            let itemText = try #require(String(data: itemData, encoding: .utf8))
            return try CELRuleJSONCodec.decode(itemText).get()
        }
    }

    @Test("translated-v1 holds 48 rules and the generated catalog keeps each one")
    func translatedV1RulesAreInTheGeneratedPreviousDefinitions() throws {
        let decoded = try Self.decodeFrozenRules()

        #expect(decoded.count == 48)
        for rule in decoded {
            #expect(previousPresetRuleDefinitions[rule.id]?.contains(rule) == true, "\(rule.id)")
        }
    }

    @Test("translated-v1 passes the previous-file checks with the same rules")
    func translatedV1PassesPreviousFileChecks() throws {
        let file = PresetSourceFile(path: "Presets/previous/translated-v1.json", text: try String(contentsOf: Self.frozenFile, encoding: .utf8))

        #expect(PresetCatalogValidator.validatePrevious([file]) == .valid(try Self.decodeFrozenRules()))
    }

    @Test("catalog-v1 holds 48 rules with the IDs of the present catalog, and only the 4 Safari rules are unchanged")
    func catalogV1IsAFrozenVersionOfThePresentCatalog() throws {
        let decoded = try Self.decodeFrozenRules(in: Self.catalogV1File)
        let presentRules = builtInPresetCatalog.flatMap(\.rules)
        let presentByID = Dictionary(uniqueKeysWithValues: presentRules.map { ($0.id, $0) })
        let unchangedIDs = Set(decoded.filter { presentByID[$0.id] == $0 }.map(\.id))

        #expect(decoded.count == 48)
        #expect(decoded.map(\.id) == presentRules.map(\.id))
        #expect(unchangedIDs == [
            UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000001")!,
            UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000002")!,
            UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000003")!,
            UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!,
        ])
    }

    @Test("the generated declaration holds the translated-v1 version, then the catalog-v1 version, of each rule")
    func generatedDeclarationHoldsBothVersionsInOrder() throws {
        let translated = try Self.decodeFrozenRules()
        let catalog = try Self.decodeFrozenRules(in: Self.catalogV1File)
        let catalogByID = Dictionary(uniqueKeysWithValues: catalog.map { ($0.id, $0) })

        #expect(previousPresetRuleDefinitions.count == 48)
        for rule in translated {
            let catalogRule = try #require(catalogByID[rule.id], "\(rule.id)")
            #expect(previousPresetRuleDefinitions[rule.id] == [rule, catalogRule], "\(rule.id)")
        }
    }
}
