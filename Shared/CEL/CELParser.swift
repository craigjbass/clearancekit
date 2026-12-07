struct CELParser {
    static let maximumNestingDepth = 64
    static let maximumExpressionHeight = 256

    static func parse(_ source: String) -> Result<CELSyntax, CELError> {
        switch CELLexer.tokens(of: source) {
        case .failure(let error):
            return .failure(error)
        case .success(let tokens):
            var state = CELParserState(tokens: tokens)
            do throws(CELError) {
                return .success(try state.parseDocument())
            } catch {
                return .failure(error)
            }
        }
    }
}

private struct CELParserState {
    private let tokens: [CELToken]
    private var position = 0
    private var depth = 0
    private var finishedHeight = 0

    init(tokens: [CELToken]) {
        self.tokens = tokens
    }

    mutating func parseDocument() throws(CELError) -> CELSyntax {
        let syntax = try parseConditional()
        let trailing = current
        guard trailing.kind == .end else {
            throw CELError.unexpectedToken(trailing.kind, trailing.location)
        }
        return syntax
    }

    private var current: CELToken {
        tokens[position]
    }

    @discardableResult
    private mutating func advance() -> CELToken {
        let token = tokens[position]
        if token.kind != .end {
            position += 1
        }
        return token
    }

    private mutating func expect(_ kind: CELTokenKind) throws(CELError) {
        let token = current
        guard token.kind == kind else {
            throw CELError.unexpectedToken(token.kind, token.location)
        }
        advance()
    }

    // Each parse method returns the syntax and leaves its tree height in finishedHeight.
    // Returning the height in a struct doubles the stack frame size of every method
    // and overflows the 512 KB stack of a Swift Testing worker thread at the nesting limit.
    private mutating func finish(_ syntax: CELSyntax, aboveHeight childHeight: Int, at location: CELSourceLocation) throws(CELError) -> CELSyntax {
        let height = childHeight + 1
        guard height <= CELParser.maximumExpressionHeight else {
            throw CELError.expressionTooTall(limit: CELParser.maximumExpressionHeight, location)
        }
        finishedHeight = height
        return syntax
    }

    private mutating func enterNesting() throws(CELError) {
        guard depth < CELParser.maximumNestingDepth else {
            throw CELError.nestingTooDeep(limit: CELParser.maximumNestingDepth, current.location)
        }
        depth += 1
    }

    private mutating func parseConditional() throws(CELError) -> CELSyntax {
        try enterNesting()
        defer { depth -= 1 }
        let condition = try parseBinary(minimumPrecedence: Self.lowestPrecedence)
        let conditionHeight = finishedHeight
        let question = current
        guard question.kind == .question else { return condition }
        advance()
        let whenTrue = try parseBinary(minimumPrecedence: Self.lowestPrecedence)
        let whenTrueHeight = finishedHeight
        try expect(.colon)
        let whenFalse = try parseConditional()
        let childHeight = max(conditionHeight, whenTrueHeight, finishedHeight)
        let syntax = CELSyntax.conditional(condition, whenTrue, whenFalse, question.location)
        return try finish(syntax, aboveHeight: childHeight, at: question.location)
    }

    private static let lowestPrecedence = 1

    private mutating func parseBinary(minimumPrecedence: Int) throws(CELError) -> CELSyntax {
        var left = try parseUnary()
        while let binary = Self.binaryOperator(for: current.kind), binary.precedence >= minimumPrecedence {
            let leftHeight = finishedHeight
            let operatorToken = advance()
            let right = try parseBinary(minimumPrecedence: binary.precedence + 1)
            let syntax = CELSyntax.binary(binary.kind, left, right, operatorToken.location)
            left = try finish(syntax, aboveHeight: max(leftHeight, finishedHeight), at: operatorToken.location)
        }
        return left
    }

    private static func binaryOperator(for kind: CELTokenKind) -> (kind: CELBinaryOperator, precedence: Int)? {
        switch kind {
        case .or: return (.or, 1)
        case .and: return (.and, 2)
        case .equal: return (.equal, 3)
        case .notEqual: return (.notEqual, 3)
        case .less: return (.less, 3)
        case .lessOrEqual: return (.lessOrEqual, 3)
        case .greater: return (.greater, 3)
        case .greaterOrEqual: return (.greaterOrEqual, 3)
        case .inKeyword: return (.in, 3)
        default: return nil
        }
    }

    private mutating func parseUnary() throws(CELError) -> CELSyntax {
        let token = current
        let unaryOperator: CELUnaryOperator
        switch token.kind {
        case .not: unaryOperator = .not
        case .minus: unaryOperator = .negate
        default: return try parseMember()
        }
        advance()
        if unaryOperator == .negate, case .intLiteral(let magnitude) = current.kind {
            return try parseNegativeLiteral(magnitude: magnitude, minus: token)
        }
        try enterNesting()
        defer { depth -= 1 }
        let operand = try parseUnary()
        return try finish(.unary(unaryOperator, operand, token.location), aboveHeight: finishedHeight, at: token.location)
    }

    private mutating func parseNegativeLiteral(magnitude: UInt64, minus: CELToken) throws(CELError) -> CELSyntax {
        advance()
        let negativeValue = try Self.negativeValue(of: magnitude, at: minus.location)
        return try finish(.literal(.int(negativeValue), minus.location), aboveHeight: 0, at: minus.location)
    }

    private static func negativeValue(of magnitude: UInt64, at location: CELSourceLocation) throws(CELError) -> Int64 {
        if magnitude == Int64.min.magnitude { return Int64.min }
        guard let positive = Int64(exactly: magnitude) else { throw CELError.integerOverflow(location) }
        return -positive
    }

    private mutating func parseMember() throws(CELError) -> CELSyntax {
        var target = try parsePrimary()
        while current.kind == .dot {
            target = try parseMemberSuffix(of: target, targetHeight: finishedHeight)
        }
        return target
    }

    private mutating func parseMemberSuffix(of target: CELSyntax, targetHeight: Int) throws(CELError) -> CELSyntax {
        let dot = advance()
        let name = try parseMemberName()
        guard current.kind == .leftParen else {
            return try finish(.select(target, field: name.text, dot.location), aboveHeight: targetHeight, at: dot.location)
        }
        advance()
        let arguments = try parseSequence(closedBy: .rightParen)
        let syntax = CELSyntax.call(target: target, function: name.text, arguments: arguments, name.location)
        return try finish(syntax, aboveHeight: max(targetHeight, finishedHeight), at: name.location)
    }

    private mutating func parseMemberName() throws(CELError) -> (text: String, location: CELSourceLocation) {
        let token = advance()
        guard case .identifier(let text) = token.kind else {
            throw CELError.unexpectedToken(token.kind, token.location)
        }
        return (text, token.location)
    }

    // Leaves the tallest item height in finishedHeight (0 when the sequence is empty).
    private mutating func parseSequence(closedBy closing: CELTokenKind) throws(CELError) -> [CELSyntax] {
        var items: [CELSyntax] = []
        var tallest = 0
        if current.kind == closing {
            advance()
            finishedHeight = tallest
            return items
        }
        while true {
            items.append(try parseConditional())
            tallest = max(tallest, finishedHeight)
            guard current.kind == .comma else { break }
            advance()
        }
        try expect(closing)
        finishedHeight = tallest
        return items
    }

    private mutating func parsePrimary() throws(CELError) -> CELSyntax {
        let token = advance()
        switch token.kind {
        case .intLiteral, .stringLiteral, .trueLiteral, .falseLiteral, .nullLiteral: return try parseLiteral(token)
        case .identifier(let name): return try parseIdentifier(name, at: token.location)
        case .leftParen: return try parseParenthesised()
        case .leftBracket:
            let items = try parseSequence(closedBy: .rightBracket)
            return try finish(.list(items, token.location), aboveHeight: finishedHeight, at: token.location)
        default: throw CELError.unexpectedToken(token.kind, token.location)
        }
    }

    private mutating func parseLiteral(_ token: CELToken) throws(CELError) -> CELSyntax {
        let literal: CELLiteral
        switch token.kind {
        case .intLiteral(let magnitude):
            guard magnitude <= UInt64(Int64.max) else { throw CELError.integerOverflow(token.location) }
            literal = .int(Int64(magnitude))
        case .stringLiteral(let value): literal = .string(value)
        case .trueLiteral: literal = .bool(true)
        case .falseLiteral: literal = .bool(false)
        default: literal = .null
        }
        return try finish(.literal(literal, token.location), aboveHeight: 0, at: token.location)
    }

    private mutating func parseIdentifier(_ name: String, at location: CELSourceLocation) throws(CELError) -> CELSyntax {
        guard current.kind == .leftParen else {
            return try finish(.identifier(name, location), aboveHeight: 0, at: location)
        }
        advance()
        let arguments = try parseSequence(closedBy: .rightParen)
        let syntax = CELSyntax.call(target: nil, function: name, arguments: arguments, location)
        return try finish(syntax, aboveHeight: finishedHeight, at: location)
    }

    private mutating func parseParenthesised() throws(CELError) -> CELSyntax {
        let inner = try parseConditional()
        try expect(.rightParen)
        return inner
    }
}
