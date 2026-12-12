import Testing

@Suite("Built-in CEL rule preset checks")
struct BuiltinCELRuleChecksTests {
    @Test("each built-in rule passes the preset rule checks", arguments: builtinCELRules)
    func eachBuiltinRulePassesPresetRuleChecks(rule: CELRuleDefinition) throws {
        let text = try CELRuleJSONCodec.encode(rule).get()

        let findings = PresetCatalogValidator.validateRuleFile(PresetSourceFile(path: "builtin/\(rule.id).json", text: text))

        #expect(findings == [])
    }

    @Test("the storage rule maps to T1685")
    func storageRuleMapsToT1685() {
        #expect(builtinCELRules[0].mitreTechniqueIDs == [MITRETechniqueID("T1685")!])
    }
}
