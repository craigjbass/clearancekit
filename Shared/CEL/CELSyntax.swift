enum CELLiteral: Equatable, Sendable {
    case bool(Bool)
    case int(Int64)
    case string(String)
    case null
}

enum CELUnaryOperator: Equatable, Sendable {
    case not
    case negate
}

enum CELBinaryOperator: Equatable, Sendable {
    case equal
    case notEqual
    case less
    case lessOrEqual
    case greater
    case greaterOrEqual
    case and
    case or
    case `in`
}

indirect enum CELSyntax: Equatable, Sendable {
    case literal(CELLiteral, CELSourceLocation)
    case identifier(String, CELSourceLocation)
    case select(CELSyntax, field: String, CELSourceLocation)
    case call(target: CELSyntax?, function: String, arguments: [CELSyntax], CELSourceLocation)
    case list([CELSyntax], CELSourceLocation)
    case unary(CELUnaryOperator, CELSyntax, CELSourceLocation)
    case binary(CELBinaryOperator, CELSyntax, CELSyntax, CELSourceLocation)
    case conditional(CELSyntax, CELSyntax, CELSyntax, CELSourceLocation)
}
