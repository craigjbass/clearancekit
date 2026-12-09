//
//  CELRuleJSONEditorState.swift
//  clearancekit
//

import Foundation

enum CELRuleJSONCheckState: Equatable {
    case notChecked
    case passed(CELRuleDefinition)
    case failed(String)
}

enum CELRuleEditTarget: Equatable {
    case newRule
    case existingRule(UUID)

    var saveMode: CELRuleSaveMode {
        switch self {
        case .newRule: return .add
        case .existingRule: return .update
        }
    }
}

struct CELRuleEditorSession: Identifiable {
    let id = UUID()
    let target: CELRuleEditTarget
    let initialText: String
}

/// The text of the JSON rule screen and the result of its last check. Any
/// change to the text clears the check, so a passed check always belongs to
/// the current text.
struct CELRuleJSONEditorState {
    private(set) var text: String
    private(set) var checkState: CELRuleJSONCheckState = .notChecked
    private(set) var cacheabilityHint: CELCacheabilityHint?
    private let target: CELRuleEditTarget

    init(text: String, target: CELRuleEditTarget) {
        self.text = text
        self.target = target
    }

    var definitionToSave: CELRuleDefinition? {
        guard case .passed(let definition) = checkState else { return nil }
        return definition
    }

    mutating func replaceText(_ newText: String) {
        guard newText != text else { return }
        text = newText
        checkState = .notChecked
        cacheabilityHint = nil
    }

    mutating func check() {
        switch CELRuleJSONCodec.decodeCompiled(text) {
        case .success(let document):
            checkState = checkedID(of: document.definition)
            cacheabilityHint = hintForPassedCheck(of: document.rule)
        case .failure(let error):
            checkState = .failed(CELRuleJSONErrorText.message(for: error))
            cacheabilityHint = nil
        }
    }

    private func hintForPassedCheck(of rule: CELRule) -> CELCacheabilityHint? {
        guard case .passed = checkState else { return nil }
        return CELCacheabilityHint(for: rule)
    }

    private func checkedID(of definition: CELRuleDefinition) -> CELRuleJSONCheckState {
        guard case .existingRule(let originalID) = target, definition.id != originalID else {
            return .passed(definition)
        }
        return .failed(CELRuleJSONErrorText.changedIDMessage(originalID: originalID))
    }
}

enum CELRuleJSONErrorText {
    static func message(for error: CELRuleJSONError) -> String {
        switch error {
        case .syntax(let line, let column, let message):
            return "Line \(line), column \(column): \(message)"
        case .unknownKey(let path):
            return "\(path): this key is not part of a rule."
        case .duplicateKey(let path):
            return "\(path): this key appears more than once."
        case .missingField(let path):
            return "\(path): this field is required."
        case .wrongType(let path, let expected):
            return "\(path): expected \(typeName(expected))."
        case .invalidValue(let path, let reason):
            return "\(path): \(reason)."
        case .celError(let field, let celError):
            return celMessage(field: field, celError)
        case .celFieldInMetadata(let path):
            return "\(path): write this in the CEL editor, not in the JSON."
        }
    }

    static func changedIDMessage(originalID: UUID) -> String {
        "id: this rule's ID is \(originalID.uuidString) and cannot change. To add a rule with a new ID, use New Rule."
    }

    static func encodeFailureMessage(for error: CELRuleJSONError) -> String {
        "ClearanceKit cannot show this rule as JSON. \(message(for: error))"
    }

    private static func typeName(_ type: CELRuleJSONType) -> String {
        switch type {
        case .object: return "an object"
        case .string: return "a string"
        case .array: return "a list"
        case .number: return "a number"
        }
    }

    private static func celMessage(field: String, _ error: CELError) -> String {
        let reason = CELErrorText.reason(for: error)
        guard let location = CELErrorText.location(of: error) else { return "\(field): \(reason)." }
        return "\(field), line \(location.line), column \(location.column): \(reason)."
    }
}

private enum CELErrorText {
    static func location(of error: CELError) -> CELSourceLocation? {
        switch error {
        case .unexpectedCharacter(_, let location),
             .unterminatedString(let location),
             .invalidEscape(let location),
             .integerOverflow(let location),
             .unexpectedToken(_, let location),
             .nestingTooDeep(_, let location),
             .expressionTooTall(_, let location),
             .unknownIdentifier(_, let location),
             .unknownField(_, let location),
             .unknownFunction(_, let location),
             .typeMismatch(_, _, let location),
             .unsupportedFeature(_, let location):
            return location
        case .sourceTooLong, .evaluationFailed, .costLimitExceeded, .internalInvariant, .wrongResultType:
            return nil
        }
    }

    static func reason(for error: CELError) -> String {
        switch error {
        case .sourceTooLong(let limit): return "the expression is longer than \(limit) characters"
        case .unexpectedCharacter(let character, _): return "unexpected character \u{201C}\(character)\u{201D}"
        case .unterminatedString: return "a string is not closed"
        case .invalidEscape: return "a string has an escape sequence that is not valid"
        case .integerOverflow: return "a number is too large"
        case .unexpectedToken(let kind, _): return "unexpected \(kind)"
        case .nestingTooDeep(let limit, _): return "the expression nests deeper than \(limit) levels"
        case .expressionTooTall(let limit, _): return "the expression is more than \(limit) levels deep"
        case .unknownIdentifier(let name, _): return "unknown name \u{201C}\(name)\u{201D}"
        case .unknownField(let name, _): return "unknown field \u{201C}\(name)\u{201D}"
        case .unknownFunction(let name, _): return "unknown function \u{201C}\(name)\u{201D}"
        case .typeMismatch(let expected, let found, _): return "expected \(expected), found \(found)"
        case .unsupportedFeature(let feature, _): return "\(feature) is not supported"
        case .evaluationFailed(let message): return message
        case .costLimitExceeded: return "the expression costs too much to evaluate"
        case .internalInvariant(let message): return "internal error: \(message)"
        case .wrongResultType(let expected, let found): return "the expression gives \(found), but this field needs \(expected)"
        }
    }
}
