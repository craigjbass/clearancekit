struct CELParser {
    static let maximumNestingDepth = 64

    static func parse(_ source: String) -> Result<CELSyntax, CELError> {
        switch CELLexer.tokens(of: source) {
        case .failure(let error):
            return .failure(error)
        case .success(let tokens):
            var state = CELParserState(tokens: tokens)
            do {
                return .success(try state.parseDocument())
            } catch let error as CELError {
                return .failure(error)
            } catch {
                preconditionFailure("CELParserState only throws CELError: \(error)")
            }
        }
    }
}

private struct CELParserState {
    private let tokens: [CELToken]
    private var position = 0
    private var depth = 0

    init(tokens: [CELToken]) {
        self.tokens = tokens
    }

    mutating func parseDocument() throws -> CELSyntax {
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

    private mutating func expect(_ kind: CELTokenKind) throws {
        let token = current
        guard token.kind == kind else {
            throw CELError.unexpectedToken(token.kind, token.location)
        }
        advance()
    }

    private mutating func descend<Result>(_ parse: (inout CELParserState) throws -> Result) throws -> Result {
        guard depth < CELParser.maximumNestingDepth else {
            throw CELError.nestingTooDeep(limit: CELParser.maximumNestingDepth, current.location)
        }
        depth += 1
        defer { depth -= 1 }
        return try parse(&self)
    }

    private mutating func parseConditional() throws -> CELSyntax {
        try descend { state in
            let condition = try state.parseOr()
            let question = state.current
            guard question.kind == .question else { return condition }
            state.advance()
            let whenTrue = try state.parseOr()
            try state.expect(.colon)
            let whenFalse = try state.parseConditional()
            return .conditional(condition, whenTrue, whenFalse, question.location)
        }
    }

    private mutating func parseOr() throws -> CELSyntax {
        var left = try parseAnd()
        while current.kind == .or {
            let operatorToken = advance()
            let right = try parseAnd()
            left = .binary(.or, left, right, operatorToken.location)
        }
        return left
    }

    private mutating func parseAnd() throws -> CELSyntax {
        var left = try parseRelation()
        while current.kind == .and {
            let operatorToken = advance()
            let right = try parseRelation()
            left = .binary(.and, left, right, operatorToken.location)
        }
        return left
    }

    private mutating func parseRelation() throws -> CELSyntax {
        var left = try parseUnary()
        while let binaryOperator = Self.relationOperator(for: current.kind) {
            let operatorToken = advance()
            let right = try parseUnary()
            left = .binary(binaryOperator, left, right, operatorToken.location)
        }
        return left
    }

    private static func relationOperator(for kind: CELTokenKind) -> CELBinaryOperator? {
        switch kind {
        case .equal: return .equal
        case .notEqual: return .notEqual
        case .less: return .less
        case .lessOrEqual: return .lessOrEqual
        case .greater: return .greater
        case .greaterOrEqual: return .greaterOrEqual
        case .inKeyword: return .in
        default: return nil
        }
    }

    private mutating func parseUnary() throws -> CELSyntax {
        let token = current
        let unaryOperator: CELUnaryOperator
        switch token.kind {
        case .not: unaryOperator = .not
        case .minus: unaryOperator = .negate
        default: return try parseMember()
        }
        advance()
        let operand = try descend { state in try state.parseUnary() }
        return .unary(unaryOperator, operand, token.location)
    }

    private mutating func parseMember() throws -> CELSyntax {
        var target = try parsePrimary()
        while current.kind == .dot {
            let dot = advance()
            let nameToken = advance()
            guard case .identifier(let name) = nameToken.kind else {
                throw CELError.unexpectedToken(nameToken.kind, nameToken.location)
            }
            guard current.kind == .leftParen else {
                target = .select(target, field: name, dot.location)
                continue
            }
            let arguments = try parseArguments()
            target = .call(target: target, function: name, arguments: arguments, nameToken.location)
        }
        return target
    }

    private mutating func parseArguments() throws -> [CELSyntax] {
        try expect(.leftParen)
        return try parseSequence(closedBy: .rightParen)
    }

    private mutating func parseSequence(closedBy closing: CELTokenKind) throws -> [CELSyntax] {
        var items: [CELSyntax] = []
        if current.kind == closing {
            advance()
            return items
        }
        while true {
            items.append(try parseConditional())
            guard current.kind == .comma else { break }
            advance()
        }
        try expect(closing)
        return items
    }

    private mutating func parsePrimary() throws -> CELSyntax {
        let token = advance()
        switch token.kind {
        case .intLiteral(let value): return .literal(.int(value), token.location)
        case .stringLiteral(let value): return .literal(.string(value), token.location)
        case .trueLiteral: return .literal(.bool(true), token.location)
        case .falseLiteral: return .literal(.bool(false), token.location)
        case .nullLiteral: return .literal(.null, token.location)
        case .identifier(let name): return try parseIdentifier(name, at: token.location)
        case .leftParen: return try parseParenthesised()
        case .leftBracket: return .list(try parseSequence(closedBy: .rightBracket), token.location)
        default: throw CELError.unexpectedToken(token.kind, token.location)
        }
    }

    private mutating func parseIdentifier(_ name: String, at location: CELSourceLocation) throws -> CELSyntax {
        guard current.kind == .leftParen else {
            return .identifier(name, location)
        }
        let arguments = try parseArguments()
        return .call(target: nil, function: name, arguments: arguments, location)
    }

    private mutating func parseParenthesised() throws -> CELSyntax {
        let inner = try parseConditional()
        try expect(.rightParen)
        return inner
    }
}
