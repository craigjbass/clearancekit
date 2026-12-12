import Foundation

struct PresetJSONSyntaxFault: Error, Equatable {
    let line: Int
    let column: Int

    var text: String {
        "the JSON is not valid at column \(column)."
    }
}

enum PresetJSONText {
    static let firstLine = 1

    // A preset file nests the rule objects two levels deeper than a rule file: the preset object and the rules list.
    private static let maximumNestingDepth = 34
    private static let syntaxErrorIndexKey = "NSJSONSerializationErrorIndex"

    static func parse(_ text: String) -> Result<Any, PresetJSONSyntaxFault> {
        if let offset = CELRuleJSONKeyScanner.offsetExceedingNestingLimit(maximumNestingDepth, in: text) {
            return .failure(fault(atUTF8Offset: offset, in: text))
        }
        let data = Data(text.utf8)
        do {
            return .success(try JSONSerialization.jsonObject(with: data))
        } catch let error as NSError {
            let offset = (error.userInfo[syntaxErrorIndexKey] as? Int) ?? data.count
            return .failure(fault(atUTF8Offset: offset, in: text))
        }
    }

    static func line(ofUTF8Offset offset: Int, in text: String) -> Int {
        CELRuleJSONCodec.lineAndColumn(ofUTF8Offset: offset, in: text).line
    }

    private static func fault(atUTF8Offset offset: Int, in text: String) -> PresetJSONSyntaxFault {
        let position = CELRuleJSONCodec.lineAndColumn(ofUTF8Offset: offset, in: text)
        return PresetJSONSyntaxFault(line: position.line, column: position.column)
    }
}
