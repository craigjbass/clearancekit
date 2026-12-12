import Foundation
import Testing

@Suite("Frozen translated preset rules")
struct PresetTranslatedV1Tests {
    private static let repositoryRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    private static let frozenFile = repositoryRoot.appendingPathComponent("Presets/previous/translated-v1.json")

    private static func decodeFrozenRules() throws -> [CELRuleDefinition] {
        let fileData = try Data(contentsOf: frozenFile)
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
            #expect(previousPresetRuleDefinitions[rule.id] == rule, "\(rule.id)")
        }
    }

    @Test("translated-v1 passes the previous-file checks with the same rules")
    func translatedV1PassesPreviousFileChecks() throws {
        let file = PresetSourceFile(path: "Presets/previous/translated-v1.json", text: try String(contentsOf: Self.frozenFile, encoding: .utf8))

        #expect(PresetCatalogValidator.validatePrevious(file) == .valid(try Self.decodeFrozenRules()))
    }
}
