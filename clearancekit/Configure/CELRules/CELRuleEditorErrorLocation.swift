//
//  CELRuleEditorErrorLocation.swift
//  clearancekit
//

import Foundation

enum CELRuleEditorErrorLocation: Equatable {
    case metadata(line: Int, column: Int)
    case appliesWhen(CELSourceLocation?)
    case evaluate(CELSourceLocation?)
    case field(path: String)

    private static let appliesWhenField = "applies.when"

    static func of(_ error: CELRuleJSONError) -> CELRuleEditorErrorLocation {
        switch error {
        case .syntax(let line, let column, _):
            return .metadata(line: line, column: column)
        case .unknownKey(let path),
             .duplicateKey(let path),
             .missingField(let path),
             .wrongType(let path, _),
             .invalidValue(let path, _),
             .celFieldInMetadata(let path):
            return .field(path: path)
        case .celError(let field, let celError):
            return field == appliesWhenField
                ? .appliesWhen(celError.sourceLocation)
                : .evaluate(celError.sourceLocation)
        }
    }

    var area: CELRuleEditorArea {
        switch self {
        case .metadata, .field: return .metadata
        case .appliesWhen: return .appliesWhen
        case .evaluate: return .evaluate
        }
    }
}
