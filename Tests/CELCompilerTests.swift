import Testing
@testable import clearancekit

@Suite("CEL compiler")
struct CELCompilerTests {
    private func failure(_ result: Result<CELCompiledProgram, CELError>) -> CELError? {
        guard case .failure(let error) = result else { return nil }
        return error
    }

    @Test("compiler returns a program for a valid expression")
    func compilesValidExpression() throws {
        let program = try CELCompiler.compile("path == \"/etc/hosts\" ? ALLOW : DENY", expecting: .decision).get()

        #expect(program.expression.resultType == .decision)
        #expect(program.analysis.variablesRead == [.path])
    }

    @Test("compiler rejects an expression above the cost limit")
    func rejectsExpressionAboveCostLimit() {
        let limit = CELCostLimit(fixed: 2, perAncestor: 0)

        let result = CELCompiler.compile("path == \"/a\"", expecting: .bool, limit: limit)

        #expect(failure(result) == .costLimitExceeded(CELCost(fixed: 3, perAncestor: 0), limit))
    }

    @Test("compiler rejects a per-ancestor cost above the limit")
    func rejectsPerAncestorCostAboveLimit() {
        let limit = CELCostLimit(fixed: 10_000, perAncestor: 1)

        let result = CELCompiler.compile("process.ancestors.exists(a, a.team_id == \"apple\")", expecting: .bool, limit: limit)

        #expect(failure(result) == .costLimitExceeded(CELCost(fixed: 3, perAncestor: 4), limit))
    }

    @Test("compiler rejects a boolean expression where a decision is expected")
    func rejectsWrongResultType() {
        let result = CELCompiler.compile("path == \"/a\"", expecting: .decision)

        #expect(failure(result) == .wrongResultType(expected: .decision, found: .bool))
    }

    @Test("compiler keeps the source text in the program")
    func keepsSourceText() throws {
        let source = "path.startsWith(\"/etc\")"

        let program = try CELCompiler.compile(source, expecting: .bool).get()

        #expect(program.source == source)
    }

    @Test("a parse error wins over a type error")
    func parseErrorWinsOverTypeError() {
        let result = CELCompiler.compile("unknownName ==", expecting: .decision)

        guard case .failure(.unexpectedToken) = result else {
            Issue.record("expected a parse error, got \(result)")
            return
        }
    }

    @Test("a type error wins over a result type error")
    func typeErrorWinsOverResultTypeError() {
        let result = CELCompiler.compile("unknownName", expecting: .decision)

        guard case .failure(.unknownIdentifier) = result else {
            Issue.record("expected a type error, got \(result)")
            return
        }
    }

    @Test("a result type error wins over a cost error")
    func resultTypeErrorWinsOverCostError() {
        let limit = CELCostLimit(fixed: 0, perAncestor: 0)

        let result = CELCompiler.compile("path == \"/a\"", expecting: .decision, limit: limit)

        #expect(failure(result) == .wrongResultType(expected: .decision, found: .bool))
    }
}
