import Testing

@Suite("CEL parser")
struct CELParserTests {
    private func parse(_ source: String) throws -> CELSyntax {
        try CELParser.parse(source).get()
    }

    private func shape(_ syntax: CELSyntax) -> String {
        switch syntax {
        case .literal(let literal, _): return "\(literal)"
        case .identifier(let name, _): return name
        case .select(let target, let field, _): return "\(shape(target)).\(field)"
        case .call(let target, let function, let arguments, _):
            let prefix = target.map { "\(shape($0))." } ?? ""
            return "\(prefix)\(function)(\(arguments.map(shape).joined(separator: ",")))"
        case .list(let items, _): return "[\(items.map(shape).joined(separator: ","))]"
        case .unary(let op, let operand, _): return "\(op)(\(shape(operand)))"
        case .binary(let op, let left, let right, _): return "\(op)(\(shape(left)),\(shape(right)))"
        case .conditional(let c, let t, let f, _): return "cond(\(shape(c)),\(shape(t)),\(shape(f)))"
        }
    }

    @Test("binds && tighter than || and ?: lowest")
    func precedence() throws {
        #expect(shape(try parse("a || b && c ? x : y")) == "cond(or(a,and(b,c)),x,y)")
    }

    @Test("parses a member call with a lambda macro")
    func lambdaMacro() throws {
        let syntax = try parse(#"process.ancestors.exists(a, a.path == "/x")"#)
        #expect(shape(syntax) == #"process.ancestors.exists(a,equal(a.path,string("/x")))"#)
        guard case .call(_, "exists", let arguments, _) = syntax, case .identifier("a", _) = arguments[0] else {
            Issue.record("first argument is not the lambda identifier")
            return
        }
    }

    @Test("parses list literals and in")
    func listsAndIn() throws {
        #expect(shape(try parse(#"x in ["a", "b"]"#)) == #"in(x,[string("a"),string("b")])"#)
        #expect(shape(try parse("[]")) == "[]")
    }

    @Test("parses function calls and nested ternary")
    func callsAndTernary() throws {
        #expect(shape(try parse("f(1, 2)")) == "f(int(1),int(2))")
        #expect(shape(try parse("a ? b : c ? d : e")) == "cond(a,b,cond(c,d,e))")
    }

    @Test("rejects nesting deeper than 64 levels")
    func rejectsDeepNesting() {
        let source = String(repeating: "(", count: 10_000) + "1"
        guard case .failure(.nestingTooDeep(let limit, _)) = CELParser.parse(source) else {
            Issue.record("expected nestingTooDeep")
            return
        }
        #expect(limit == 64)
    }

    @Test("rejects deeply repeated unary operators")
    func rejectsDeepUnary() {
        let source = String(repeating: "!", count: 10_000) + "x"
        guard case .failure(.nestingTooDeep(64, _)) = CELParser.parse(source) else {
            Issue.record("expected nestingTooDeep")
            return
        }
    }

    @Test("accepts nesting within the limit")
    func acceptsModerateNesting() throws {
        let source = String(repeating: "(", count: 30) + "1" + String(repeating: ")", count: 30)
        #expect(shape(try parse(source)) == "int(1)")
    }

    @Test("rejects a trailing token")
    func rejectsTrailingToken() {
        #expect(CELParser.parse("a b") == .failure(.unexpectedToken(.identifier("b"), CELSourceLocation(offset: 2, line: 1, column: 3))))
    }

    @Test("rejects a missing operand at the end of input")
    func rejectsMissingOperand() {
        #expect(CELParser.parse("a ==") == .failure(.unexpectedToken(.end, CELSourceLocation(offset: 4, line: 1, column: 5))))
    }

    @Test("folds minus and an integer literal into one negative literal")
    func foldsNegativeLiteral() throws {
        guard case .literal(.int(let value), _) = try parse("-9223372036854775808") else {
            Issue.record("expected an integer literal")
            return
        }
        #expect(value == Int64.min)
    }

    @Test("rejects a negated magnitude above Int64.min")
    func rejectsNegatedMagnitudeAboveMinimum() {
        let result = CELParser.parse("-9223372036854775809")
        #expect(result == .failure(.integerOverflow(CELSourceLocation(offset: 1, line: 1, column: 2))))
    }

    @Test("a member access after a negative literal is an unexpected token")
    func memberAfterNegativeLiteral() {
        let result = CELParser.parse("-1.x")
        #expect(result == .failure(.unexpectedToken(.dot, CELSourceLocation(offset: 2, line: 1, column: 3))))
    }

    @Test("rejects an unfolded magnitude above Int64.max")
    func rejectsUnfoldedMagnitude() {
        let location = CELSourceLocation(offset: 0, line: 1, column: 1)
        #expect(CELParser.parse("9223372036854775808") == .failure(.integerOverflow(location)))
        let parenthesised = CELParser.parse("-(9223372036854775808)")
        #expect(parenthesised == .failure(.integerOverflow(CELSourceLocation(offset: 2, line: 1, column: 3))))
    }

    @Test("parses unary not and negative integers")
    func unaryOperators() throws {
        #expect(shape(try parse("!a")) == "not(a)")
        #expect(shape(try parse("-1")) == "int(-1)")
        #expect(shape(try parse("-x")) == "negate(x)")
        #expect(shape(try parse("!!a == -2")) == "equal(not(not(a)),int(-2))")
    }

    @Test("rejects a long || chain taller than the expression height limit")
    func rejectsTallOrChain() {
        let source = String(repeating: "a||", count: 5_000) + "a"
        guard case .failure(.expressionTooTall(256, _)) = CELParser.parse(source) else {
            Issue.record("expected expressionTooTall")
            return
        }
    }

    @Test("rejects a long member chain taller than the expression height limit")
    func rejectsTallMemberChain() {
        let source = "a" + String(repeating: ".b", count: 5_000)
        guard case .failure(.expressionTooTall(256, _)) = CELParser.parse(source) else {
            Issue.record("expected expressionTooTall")
            return
        }
    }

    @Test("accepts a 200-term || chain")
    func acceptsModerateOrChain() throws {
        let source = Array(repeating: "a", count: 200).joined(separator: "||")
        _ = try parse(source)
    }

    @Test("accepts 64 levels of nesting and rejects 65")
    func nestingBoundary() throws {
        let acceptedParentheses = CELParser.maximumNestingDepth - 1
        let accepted = String(repeating: "(", count: acceptedParentheses) + "1" + String(repeating: ")", count: acceptedParentheses)
        let rejected = String(repeating: "(", count: acceptedParentheses + 1) + "1" + String(repeating: ")", count: acceptedParentheses + 1)

        #expect(shape(try parse(accepted)) == "int(1)")
        guard case .failure(.nestingTooDeep(64, _)) = CELParser.parse(rejected) else {
            Issue.record("expected nestingTooDeep at 65 levels")
            return
        }
    }

    @Test("rejects deep nesting through list items, call arguments and ternary false-branches", arguments: [
        String(repeating: "[", count: 100) + "1" + String(repeating: "]", count: 100),
        String(repeating: "f(", count: 100) + "1" + String(repeating: ")", count: 100),
        String(repeating: "true ? 1 : ", count: 100) + "1"
    ])
    func rejectsDeepNestingThroughConstructs(source: String) {
        guard case .failure(.nestingTooDeep(64, _)) = CELParser.parse(source) else {
            Issue.record("expected nestingTooDeep")
            return
        }
    }
}
