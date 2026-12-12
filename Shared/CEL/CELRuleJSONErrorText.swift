import Foundation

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

    static func testCaseLabel(of testCase: CELRuleTestCase, at index: Int) -> String {
        guard let name = testCase.name, !name.isEmpty else { return "tests[\(index)]" }
        return name
    }

    static func testResultLine(label: String, expected: CELRuleTestOutcome, result: CELRuleTestResult) -> String? {
        switch result {
        case .passed:
            return nil
        case .failed(let actual):
            return "\(label): expected \(CELRuleJSONCodec.outcomeName(expected)), got \(CELRuleJSONCodec.outcomeName(actual))."
        case .runFailed(let celError):
            return "\(label): the rule failed to run: \(celDetail(celError))"
        }
    }

    static func typeName(_ type: CELRuleJSONType) -> String {
        switch type {
        case .object: return "an object"
        case .string: return "a string"
        case .array: return "a list"
        case .number: return "a number"
        }
    }

    static func celDetail(_ error: CELError) -> String {
        let reason = CELErrorText.reason(for: error)
        guard let location = error.sourceLocation else { return "\(reason)." }
        return "line \(location.line), column \(location.column): \(reason)."
    }

    private static func celMessage(field: String, _ error: CELError) -> String {
        let detail = celDetail(error)
        guard error.sourceLocation != nil else { return "\(field): \(detail)" }
        return "\(field), \(detail)"
    }
}

private enum CELErrorText {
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
