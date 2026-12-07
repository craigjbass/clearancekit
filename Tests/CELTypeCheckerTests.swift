import Testing

@Suite("CEL type checker")
struct CELTypeCheckerTests {
    private func check(_ source: String) throws -> CELTypedExpression {
        let syntax = try CELParser.parse(source).get()
        return try CELTypeChecker.check(syntax, in: .faaRule).get()
    }

    private func checkError(_ source: String) throws -> CELError? {
        let syntax = try CELParser.parse(source).get()
        guard case .failure(let error) = CELTypeChecker.check(syntax, in: .faaRule) else { return nil }
        return error
    }

    private func shape(_ node: CELIR) -> String {
        switch node {
        case .constant(let index): return "const(\(index))"
        case .loadVariable(let variable): return "\(variable)"
        case .loadField(let target, let field): return "\(shape(target)).\(field)"
        case .loadAncestors(let target): return "\(shape(target)).ancestors"
        case .loadLoopVariable(let slot): return "loop(\(slot))"
        case .not(let operand): return "not(\(shape(operand)))"
        case .and(let left, let right): return "and(\(shape(left)),\(shape(right)))"
        case .or(let left, let right): return "or(\(shape(left)),\(shape(right)))"
        case .conditional(let condition, let whenTrue, let whenFalse):
            return "cond(\(shape(condition)),\(shape(whenTrue)),\(shape(whenFalse)))"
        case .compare(let comparison, let left, let right): return "\(comparison)(\(shape(left)),\(shape(right)))"
        case .inStringSet(let operand, let setIndex): return "inSet(\(shape(operand)),\(setIndex))"
        case .inList(let operand, let list): return "inList(\(shape(operand)),\(shape(list)))"
        case .stringFunction(let function, let target, let argument):
            return "\(function)(\(shape(target))\(argument.map { ",\(shape($0))" } ?? ""))"
        case .exists(let list, let slot, let body): return "exists(\(shape(list)),\(slot),\(shape(body)))"
        case .all(let list, let slot, let body): return "all(\(shape(list)),\(slot),\(shape(body)))"
        case .isNull(let operand): return "isNull(\(shape(operand)))"
        }
    }

    @Test("types a decision ternary as decision")
    func decisionTernary() throws {
        let typed = try check(#"process.team_id == "apple" ? ALLOW : DENY"#)
        #expect(typed.type == .decision)
        #expect(shape(typed.root) == "cond(equal(process.teamID,const(0)),const(1),const(2))")
        #expect(typed.constants.values == [.string("apple"), .decision(.allow), .decision(.deny)])
    }

    @Test("rejects a ternary whose branches differ in type")
    func rejectsMixedTernary() throws {
        let error = try checkError(#"path == "/x" ? ALLOW : "a""#)
        guard case .typeMismatch(expected: .decision, found: .string, _) = error else {
            Issue.record("expected typeMismatch, got \(String(describing: error))")
            return
        }
    }

    @Test("rejects a ternary whose condition is not bool")
    func rejectsNonBoolCondition() throws {
        let error = try checkError(#"path ? ALLOW : DENY"#)
        guard case .typeMismatch(expected: .bool, found: .string, _) = error else {
            Issue.record("expected typeMismatch, got \(String(describing: error))")
            return
        }
    }

    @Test("lowers a literal string list after in to a string set in the constant pool")
    func literalStringListBecomesSet() throws {
        let typed = try check(#"process.signature in ["apple:a", "apple:b", "apple:a"]"#)
        #expect(typed.type == .bool)
        #expect(shape(typed.root) == "inSet(process.signature,0)")
        #expect(typed.constants.stringSets == [["apple:a", "apple:b"]])
    }

    @Test("lowers in with a non-literal list to inList")
    func nonLiteralListBecomesInList() throws {
        let typed = try check(#"1 in [1, 2]"#)
        #expect(shape(typed.root) == "inList(const(0),const(1))")
        #expect(typed.constants.values == [.int(1), .list([.int(1), .int(2)])])
    }

    @Test("rejects in when the item type does not match the list")
    func rejectsMismatchedIn() throws {
        let error = try checkError(#"1 in ["a"]"#)
        guard case .typeMismatch(expected: .string, found: .int, _) = error else {
            Issue.record("expected typeMismatch, got \(String(describing: error))")
            return
        }
    }

    @Test("lowers exists to a loop node with its own slot")
    func existsGetsSlot() throws {
        let typed = try check(#"process.ancestors.exists(a, a.path == "/x") && process.ancestors.all(b, b.team_id == "apple")"#)
        #expect(shape(typed.root) == "and(exists(process.ancestors,0,equal(loop(0).path,const(0))),all(process.ancestors,1,equal(loop(1).teamID,const(1))))")
        #expect(typed.loopSlotCount == 2)
    }

    @Test("rejects a macro whose first argument is not an identifier")
    func rejectsNonIdentifierLoopVariable() throws {
        let error = try checkError(#"process.ancestors.exists(a.b, true)"#)
        guard case .unsupportedFeature = error else {
            Issue.record("expected unsupportedFeature, got \(String(describing: error))")
            return
        }
    }

    @Test("rejects a loop variable named like an environment variable")
    func rejectsShadowingLoopVariable() throws {
        let error = try checkError(#"process.ancestors.exists(path, path.path == "/x")"#)
        guard case .unsupportedFeature = error else {
            Issue.record("expected unsupportedFeature, got \(String(describing: error))")
            return
        }
    }

    @Test("rejects the ancestors field on an ancestor")
    func rejectsAncestorsOfAncestor() throws {
        let error = try checkError(#"process.ancestors.exists(a, a.ancestors.exists(b, true))"#)
        guard case .unknownField("ancestors", _) = error else {
            Issue.record("expected unknownField, got \(String(describing: error))")
            return
        }
    }

    @Test("types responsible as nullable and allows == null")
    func responsibleNullable() throws {
        let typed = try check("responsible == null")
        #expect(typed.type == .bool)
        #expect(shape(typed.root) == "isNull(responsible)")
        #expect(shape(try check("responsible != null").root) == "not(isNull(responsible))")
    }

    @Test("rejects field access on a nullable process without a null check")
    func rejectsUncheckedNullable() throws {
        let error = try checkError(#"responsible.path == "/x""#)
        guard case .typeMismatch(expected: .process, found: .nullable(.process), _) = error else {
            Issue.record("expected typeMismatch, got \(String(describing: error))")
            return
        }
    }

    @Test("allows field access on responsible inside the branch that excludes null")
    func narrowsResponsibleInConditional() throws {
        let whenEqualNull = try check(#"responsible == null ? DENY : responsible.path == "/x" ? ALLOW : DENY"#)
        #expect(whenEqualNull.type == .decision)
        let whenNotNull = try check(#"responsible != null ? (responsible.signature in ["a:b"] ? ALLOW : DENY) : DENY"#)
        #expect(whenNotNull.type == .decision)
        let wrongBranch = try checkError(#"responsible == null ? (responsible.path == "/x" ? ALLOW : DENY) : DENY"#)
        guard case .typeMismatch(expected: .process, found: .nullable(.process), _) = wrongBranch else {
            Issue.record("expected typeMismatch, got \(String(describing: wrongBranch))")
            return
        }
    }

    @Test("rejects field access on responsible outside a narrowing conditional branch", arguments: [
        #"(responsible == null ? DENY : ALLOW) == ALLOW && responsible.path == "x""#,
        #"(responsible != null ? true : false) ? responsible.path == "x" : false"#,
        #"responsible != null && responsible.path == "x""#
    ])
    func rejectsNullableOutsideNarrowedBranch(source: String) throws {
        let error = try checkError(source)
        guard case .typeMismatch(expected: .process, found: .nullable(.process), _) = error else {
            Issue.record("expected typeMismatch, got \(String(describing: error))")
            return
        }
    }

    @Test("gives nested macros their own slots")
    func nestedMacroSlots() throws {
        let typed = try check("process.ancestors.exists(a, process.ancestors.all(b, a.path == b.path))")
        #expect(shape(typed.root) == "exists(process.ancestors,0,all(process.ancestors,1,equal(loop(0).path,loop(1).path)))")
        #expect(typed.loopSlotCount == 2)
    }

    @Test("names types in error text without module prefixes")
    func errorTextNamesTypes() throws {
        #expect(try checkError("process == process") == .unsupportedFeature("equality on process", CELSourceLocation(offset: 0, line: 1, column: 1)))
        #expect(try checkError("path.exists(a, true)") == .unsupportedFeature("exists on string: the target must be a list", CELSourceLocation(offset: 0, line: 1, column: 1)))
        #expect(CELType.nullable(.process).description == "nullable(process)")
        #expect(CELType.list(.string).description == "list(string)")
    }

    @Test("rejects matches, map and filter as unsupported")
    func rejectsUnsupportedFunctions() throws {
        #expect(try checkError(#"path.matches("x")"#) == .unsupportedFeature("matches", CELSourceLocation(offset: 5, line: 1, column: 6)))
        #expect(try checkError(#"process.ancestors.map(a, a.path) == ["x"]"#) == .unsupportedFeature("map", CELSourceLocation(offset: 18, line: 1, column: 19)))
        #expect(try checkError(#"process.ancestors.filter(a, true) == []"#) == .unsupportedFeature("filter", CELSourceLocation(offset: 18, line: 1, column: 19)))
    }

    @Test("rejects an unknown function")
    func rejectsUnknownFunction() throws {
        #expect(try checkError(#"path.frobnicate("x")"#) == .unknownFunction("frobnicate", CELSourceLocation(offset: 5, line: 1, column: 6)))
    }

    @Test("rejects an unknown identifier")
    func rejectsUnknownIdentifier() throws {
        #expect(try checkError("uid == 0") == .unknownIdentifier("uid", CELSourceLocation(offset: 0, line: 1, column: 1)))
    }

    @Test("rejects an unknown field such as process.uid")
    func rejectsUnknownField() throws {
        #expect(try checkError("process.uid == 0") == .unknownField("uid", CELSourceLocation(offset: 7, line: 1, column: 8)))
    }

    @Test("resolves READ, WRITE, ALLOW, DENY and REQUIRE_AUTHORIZATION as constants")
    func resolvesConstants() throws {
        let typed = try check("access == READ || access == WRITE ? (true ? ALLOW : DENY) : REQUIRE_AUTHORIZATION")
        #expect(typed.type == .decision)
        #expect(typed.constants.values == [
            .accessKind(.read), .accessKind(.write), .bool(true),
            .decision(.allow), .decision(.deny), .decision(.requireAuthorization)
        ])
    }

    @Test("lowers string functions and size")
    func lowersStringFunctions() throws {
        let typed = try check(#"path.startsWith("/a") && path.endsWith("b") && operation.contains("c") && size(path) > 2 && path.size() <= -1"#)
        #expect(shape(typed.root) == "and(and(and(and(startsWith(path,const(0)),endsWith(path,const(1))),contains(operation,const(2))),greater(size(path),const(3))),lessOrEqual(size(path),const(4)))")
        #expect(typed.constants.values == [.string("/a"), .string("b"), .string("c"), .int(2), .int(-1)])
    }

    @Test("rejects ordering on decisions")
    func rejectsOrderingOnDecisions() throws {
        let error = try checkError("ALLOW < DENY")
        guard case .typeMismatch(expected: .int, found: .decision, _) = error else {
            Issue.record("expected typeMismatch, got \(String(describing: error))")
            return
        }
    }

    @Test("popping an empty value stack gives internalInvariant")
    func emptyValueStack() {
        var stack = CELLoweredValueStack()
        #expect(throws: CELError.internalInvariant("type checker value stack is empty")) { _ = try stack.pop() }
    }

    @Test("belowTopType with one value gives internalInvariant")
    func shortValueStack() {
        var stack = CELLoweredValueStack()
        stack.push(CELLoweredNode(ir: .constant(index: 0), type: .bool))
        #expect(throws: CELError.internalInvariant("type checker value stack has fewer than two values")) { _ = try stack.belowTopType() }
    }

    @Test("popping an empty loop stack gives internalInvariant")
    func emptyLoopStack() {
        var stack = CELActiveLoopStack()
        #expect(throws: CELError.internalInvariant("type checker has no active loop")) { _ = try stack.pop() }
    }

    @Test("negating Int64.min reports integerOverflow")
    func negatingMinimumOverflows() throws {
        let error = try checkError("- -9223372036854775808 == 1")
        guard case .integerOverflow = error else {
            Issue.record("expected integerOverflow, got \(String(describing: error))")
            return
        }
    }

    @Test("double negation of a literal is a positive constant")
    func doubleNegation() throws {
        let typed = try check("--1 == 1")
        #expect(typed.constants.values == [.int(1), .int(1)])
    }

    @Test("a list literal holds Int64.min")
    func listHoldsMinimum() throws {
        let typed = try check("1 in [-9223372036854775808]")
        #expect(typed.constants.values.contains(.list([.int(Int64.min)])))
    }

    @Test("rejects negation of a non-literal")
    func rejectsNegatedVariable() throws {
        let error = try checkError("-size(path) == 1")
        guard case .unsupportedFeature = error else {
            Issue.record("expected unsupportedFeature, got \(String(describing: error))")
            return
        }
    }

    @Test("type-checks a 200-term || chain and a 60-deep parenthesised expression")
    func checksDeepExpressions() throws {
        let chain = Array(repeating: #"path == "/x""#, count: 200).joined(separator: " || ")
        #expect(try check(chain).type == .bool)
        let parenthesised = String(repeating: "(", count: 60) + "!true" + String(repeating: ")", count: 60)
        #expect(try check(parenthesised).type == .bool)
    }

    @Test("type-checks an expression at the parser height limit")
    func checksExpressionAtHeightLimit() throws {
        let chain = Array(repeating: "true", count: CELParser.maximumExpressionHeight).joined(separator: " || ")
        #expect(try check(chain).type == .bool)
    }
}
