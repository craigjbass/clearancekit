import Foundation
import Testing

private enum CELRuleJSONFuzzSettings {
    static let seed: UInt64 = 0xC0DEC
    static let inputCount = 5_000
    static let longestByteSequence = 200
    static let longestTokenSequence = 60
    static let deepNestingLevels = 200_000
}

private enum CELRuleJSONFuzzKind: CaseIterable {
    case randomBytes
    case randomTokens
    case mutatedExample
}

private enum CELRuleJSONFuzzMutation: CaseIterable {
    case deleteCharacter
    case duplicateKey
    case swapTokens
    case replaceValue
}

private enum CELRuleJSONFuzzVocabulary {
    static let tokens = [
        "{", "}", "[", "]", ":", ",", "\"id\"", "\"title\"", "\"applies\"", "\"path\"", "\"when\"", "\"evaluate\"", "\"mitre\"",
        "\"description\"", "\"authorizationSessionSeconds\"", "\"\\u0074itle\"", "\"\\ud800\"", "\"/etc\"", "\"ALLOW\"", "\"T1556\"",
        "true", "false", "null", "0", "-1", "1e999", "300", "\"", "\\", " ", "\n"
    ]
    static let replacements = ["true", "1", "[]", "{}", "null"]
}

@Suite("CEL rule JSON codec fuzz")
struct CELRuleJSONCodecFuzzTests {
    private static func randomBytes(_ generator: inout SplitMix64) -> String {
        let count = Int.random(in: 0...CELRuleJSONFuzzSettings.longestByteSequence, using: &generator)
        let bytes = (0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func randomTokens(_ generator: inout SplitMix64) -> String {
        let count = Int.random(in: 0...CELRuleJSONFuzzSettings.longestTokenSequence, using: &generator)
        return (0..<count).map { _ in CELRuleJSONFuzzVocabulary.tokens.randomElement(using: &generator)! }.joined()
    }

    private static func mutatedExample(_ generator: inout SplitMix64) -> String {
        var text = CELRuleJSONCodecTests.specExample
        switch CELRuleJSONFuzzMutation.allCases.randomElement(using: &generator)! {
        case .deleteCharacter:
            text.remove(at: text.index(text.startIndex, offsetBy: Int.random(in: 0..<text.count, using: &generator)))
        case .duplicateKey:
            let key = ["title", "id", "applies", "evaluate", "mitre"].randomElement(using: &generator)!
            text = text.replacingOccurrences(of: "{\n", with: "{\n  \"\(key)\": 1,\n", options: [], range: text.startIndex..<text.index(text.startIndex, offsetBy: 3))
        case .swapTokens:
            var parts = text.components(separatedBy: " ")
            let first = Int.random(in: 0..<parts.count, using: &generator)
            let second = Int.random(in: 0..<parts.count, using: &generator)
            parts.swapAt(first, second)
            text = parts.joined(separator: " ")
        case .replaceValue:
            let victims = ["\"Protect PAM configuration\"", "[\"T1556.003\"]", "300", "\"/etc/pam.d\"", "\"access == WRITE\""]
            text = text.replacingOccurrences(of: victims.randomElement(using: &generator)!, with: CELRuleJSONFuzzVocabulary.replacements.randomElement(using: &generator)!)
        }
        return text
    }

    @Test("decode returns for every input and every success round trips")
    func decodeNeverTraps() throws {
        var generator = SplitMix64(seed: CELRuleJSONFuzzSettings.seed)
        var successCount = 0
        for _ in 0..<CELRuleJSONFuzzSettings.inputCount {
            let text: String
            switch CELRuleJSONFuzzKind.allCases.randomElement(using: &generator)! {
            case .randomBytes: text = Self.randomBytes(&generator)
            case .randomTokens: text = Self.randomTokens(&generator)
            case .mutatedExample: text = Self.mutatedExample(&generator)
            }
            guard case .success(let definition) = CELRuleJSONCodec.decode(text) else { continue }
            successCount += 1
            #expect(try CELRuleJSONCodec.decode(CELRuleJSONCodec.encode(definition).get()).get() == definition)
        }
        #expect(successCount > 0)
    }

    @Test("deep nesting returns a syntax error and the key scanner does not recurse")
    func deepNesting() {
        let decodableLevels = 20_000
        let decodableText = String(repeating: "[", count: decodableLevels) + String(repeating: "]", count: decodableLevels)
        guard case .failure(.syntax(_, _, _)) = CELRuleJSONCodec.decode(decodableText) else {
            Issue.record("expected a syntax error for deep nesting")
            return
        }
        let levels = CELRuleJSONFuzzSettings.deepNestingLevels
        let nestedArrays = String(repeating: "[", count: levels) + String(repeating: "]", count: levels)
        let nestedObjects = String(repeating: "{\"a\":", count: levels) + "1" + String(repeating: "}", count: levels)
        for text in [nestedArrays, nestedObjects] {
            #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: text) == nil)
        }
    }

    @Test("the key scanner scans an object with 50,000 keys in linear time")
    func scannerLinearTime() {
        let keyCount = 50_000
        let body = (0..<keyCount).map { "\"key\($0)\":1" }.joined(separator: ",")
        let text = "{\(body)}"
        let start = ContinuousClock.now
        #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: text) == nil)
        #expect(ContinuousClock.now - start < .seconds(2))
    }

    @Test("the key scanner finds duplicates and returns nil on malformed text")
    func scannerBounds() {
        #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: "{\"a\":1,\"a\":2}") == "a")
        #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: "{\"a\":{\"b\":1,\"b\":2}}") == "a.b")
        #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: "{\"a\":[{\"b\":1},{\"b\":2}]}") == nil)
        #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: "{\"a\":\"{\\\"b\\\":1,\\\"b\\\":2}\"}") == nil)
        #expect(CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: "\"unterminated") == nil)
    }
}
