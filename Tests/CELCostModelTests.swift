import Testing
@testable import clearancekit

@Suite("CEL cost model")
struct CELCostModelTests {
    private func cost(of source: String) throws -> CELCost {
        let syntax = try CELParser.parse(source).get()
        return CELCostModel.cost(of: try CELTypeChecker.check(syntax, in: .faaRule).get())
    }

    private let emptyPool = CELConstantPool(values: [], stringSets: [])

    private func cost(of root: CELIR, constants: CELConstantPool) -> CELCost {
        CELCostModel.cost(of: CELTypedExpression(root: root, type: .bool, constants: constants, loopSlotCount: 2))
    }

    @Test("cost of a loop over ancestors is the body cost per ancestor")
    func loopOverAncestorsCostsBodyPerAncestor() {
        let body = CELIR.compare(.equal, .loadField(.loadLoopVariable(slot: 0), .teamID), .constant(index: 0))
        let loop = CELIR.exists(list: .loadAncestors(.loadVariable(.process)), slot: 0, body: body)

        let result = cost(of: loop, constants: CELConstantPool(values: [.string("apple")], stringSets: []))

        #expect(result == CELCost(fixed: 3, perAncestor: 4))
    }

    @Test("cost of a string-set membership test is constant")
    func stringSetMembershipIsConstant() throws {
        let result = try cost(of: "process.team_id in [\"apple\", \"x\", \"y\", \"z\"]")

        #expect(result == CELCost(fixed: 3, perAncestor: 0))
    }

    @Test("cost of a string function is one node plus its operands")
    func stringFunctionCostsOneNode() throws {
        let result = try cost(of: "path.startsWith(\"/etc\")")

        #expect(result == CELCost(fixed: 3, perAncestor: 0))
    }

    @Test("cost of a conditional is the condition plus the higher branch")
    func conditionalTakesHigherBranch() {
        let expensive = CELIR.and(.loadVariable(.path), .loadVariable(.path))
        let result = cost(of: .conditional(.loadVariable(.path), .loadVariable(.path), expensive), constants: emptyPool)

        #expect(result == CELCost(fixed: 1 + 1 + 3, perAncestor: 0))
    }

    @Test("cost of a loop over a literal list is body cost times list length")
    func literalListLoopMultipliesByLength() {
        let pool = CELConstantPool(values: [.list([.string("a"), .string("b"), .string("c")])], stringSets: [])
        let loop = CELIR.exists(list: .constant(index: 0), slot: 0, body: .loadLoopVariable(slot: 0))

        #expect(cost(of: loop, constants: pool) == CELCost(fixed: 1 + 1 + 3, perAncestor: 0))
    }

    @Test("cost of a nested ancestor loop assumes the maximum ancestor depth")
    func nestedAncestorLoopUsesMaximumDepth() {
        let inner = CELIR.exists(list: .loadAncestors(.loadVariable(.responsible)), slot: 1, body: .loadLoopVariable(slot: 1))
        let outer = CELIR.exists(list: .loadAncestors(.loadVariable(.process)), slot: 0, body: inner)

        let result = cost(of: outer, constants: emptyPool)

        let innerFixed = 1 + 2
        let innerPerAncestor = 1
        #expect(result == CELCost(fixed: 3, perAncestor: innerFixed + innerPerAncestor * CELCostModel.maximumAncestorDepthForCost))
    }

    @Test("cost of an all loop over ancestors matches an exists loop")
    func allLoopCostsLikeExistsLoop() throws {
        let result = try cost(of: #"process.ancestors.all(a, a.team_id == "apple")"#)

        #expect(result == CELCost(fixed: 3, perAncestor: 4))
    }

    @Test("cost of an ancestor loop inside a literal-list loop is multiplied by the list length")
    func ancestorLoopInsideLiteralListLoop() {
        let pool = CELConstantPool(values: [.list([.string("a"), .string("b"), .string("c")])], stringSets: [])
        let inner = CELIR.exists(list: .loadAncestors(.loadVariable(.process)), slot: 1, body: .loadLoopVariable(slot: 1))
        let outer = CELIR.exists(list: .constant(index: 0), slot: 0, body: inner)

        #expect(cost(of: outer, constants: pool) == CELCost(fixed: 2 + 3 * 3, perAncestor: 3 * 1))
    }

    @Test("cost of three nested ancestor loops multiplies by the maximum depth at each level")
    func threeDeepAncestorLoops() {
        let innermost = CELIR.exists(list: .loadAncestors(.loadVariable(.process)), slot: 2, body: .loadLoopVariable(slot: 2))
        let middle = CELIR.exists(list: .loadAncestors(.loadVariable(.responsible)), slot: 1, body: innermost)
        let outer = CELIR.exists(list: .loadAncestors(.loadVariable(.process)), slot: 0, body: middle)
        let depth = CELCostModel.maximumAncestorDepthForCost

        let innermostCost = CELCost(fixed: 3, perAncestor: 1)
        let middleCost = CELCost(fixed: 3, perAncestor: innermostCost.perAncestor * depth + innermostCost.fixed)
        let outerCost = CELCost(fixed: 3, perAncestor: middleCost.perAncestor * depth + middleCost.fixed)

        #expect(outerCost == CELCost(fixed: 3, perAncestor: 4_291))
        #expect(cost(of: outer, constants: emptyPool) == outerCost)
    }

    @Test("cost saturates at Int.max instead of trapping when ancestor loops nest deeply")
    func costSaturatesOnOverflow() throws {
        let levels = 15
        var source = "true"
        for level in (0..<levels).reversed() {
            source = "process.ancestors.exists(a\(level), \(source))"
        }

        let result = try cost(of: source)

        #expect(result == CELCost(fixed: 3, perAncestor: Int.max))
        #expect(result.exceeds(.faaRule))
    }

    @Test("saturated cost is rejected by the compiler")
    func compilerRejectsSaturatedCost() {
        var source = "true"
        for level in (0..<15).reversed() {
            source = "process.ancestors.exists(a\(level), \(source))"
        }

        guard case .failure(.costLimitExceeded(let reported, _)) = CELCompiler.compile(source, expecting: .bool) else {
            Issue.record("expected costLimitExceeded")
            return
        }
        #expect(reported.perAncestor == Int.max)
    }

    @Test("cost arithmetic saturates on addition and repetition")
    func costArithmeticSaturates() {
        let large = CELCost(fixed: Int.max, perAncestor: Int.max)

        #expect(large.adding(CELCost(fixed: 1, perAncestor: 1)) == large)
        #expect(CELCost(fixed: 2, perAncestor: 3).repeated(Int.max) == large)
    }
}
