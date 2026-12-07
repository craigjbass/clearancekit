enum CELTokenKind: Equatable, Sendable {
    case identifier(String)
    case stringLiteral(String)
    case intLiteral(magnitude: UInt64)
    case trueLiteral
    case falseLiteral
    case nullLiteral
    case equal
    case notEqual
    case less
    case lessOrEqual
    case greater
    case greaterOrEqual
    case and
    case or
    case not
    case minus
    case question
    case colon
    case dot
    case comma
    case leftParen
    case rightParen
    case leftBracket
    case rightBracket
    case inKeyword
    case end
}

struct CELToken: Equatable, Sendable {
    let kind: CELTokenKind
    let location: CELSourceLocation
}
