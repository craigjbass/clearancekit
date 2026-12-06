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
}
