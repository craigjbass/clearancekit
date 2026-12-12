enum CELError: Error, Equatable, Sendable {
    case sourceTooLong(limit: Int)
    case unexpectedCharacter(Character, CELSourceLocation)
    case unterminatedString(CELSourceLocation)
    case invalidEscape(CELSourceLocation)
    case integerOverflow(CELSourceLocation)
    case unexpectedToken(CELTokenKind, CELSourceLocation)
    case nestingTooDeep(limit: Int, CELSourceLocation)
    case expressionTooTall(limit: Int, CELSourceLocation)
    case unknownIdentifier(String, CELSourceLocation)
    case unknownField(String, CELSourceLocation)
    case unknownFunction(String, CELSourceLocation)
    case typeMismatch(expected: CELType, found: CELType, CELSourceLocation)
    case unsupportedFeature(String, CELSourceLocation)
    case evaluationFailed(String)
    case costLimitExceeded(CELCost, CELCostLimit)
    case internalInvariant(String)
    case wrongResultType(expected: CELType, found: CELType)
}

extension CELError {
    var sourceLocation: CELSourceLocation? {
        switch self {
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
}
