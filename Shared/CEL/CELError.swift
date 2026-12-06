enum CELError: Error, Equatable, Sendable {
    case sourceTooLong(limit: Int)
    case unexpectedCharacter(Character, CELSourceLocation)
    case unterminatedString(CELSourceLocation)
    case invalidEscape(CELSourceLocation)
    case integerOverflow(CELSourceLocation)
}
