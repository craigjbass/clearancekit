import Foundation

enum CELRuleJSONType: Equatable {
    case object
    case string
    case array
    case number
}

enum CELRuleJSONError: Error, Equatable {
    case syntax(line: Int, column: Int, message: String)
    case unknownKey(path: String)
    case duplicateKey(path: String)
    case missingField(path: String)
    case wrongType(path: String, expected: CELRuleJSONType)
    case invalidValue(path: String, reason: String)
    case celError(field: String, CELError)
    case celFieldInMetadata(path: String)
}
