enum CELError: Error, Equatable, Sendable {
    case sourceTooLong(limit: Int)
    case unexpectedCharacter(Character, CELSourceLocation)
    case unterminatedString(CELSourceLocation)
    case invalidEscape(CELSourceLocation)
    case integerOverflow(CELSourceLocation)
    case unexpectedToken(CELTokenKind, CELSourceLocation)
    case nestingTooDeep(limit: Int, CELSourceLocation)
    case expressionTooTall(limit: Int, CELSourceLocation)
}
