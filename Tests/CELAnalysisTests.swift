import Foundation
import Testing
@testable import clearancekit

@Suite("CEL analysis")
struct CELAnalysisTests {
    private static let secondaryThreadStackSize = 512 * 1024
    private static let chainHeight = 256

    private func analysis(of source: String) throws -> CELAnalysis {
        let syntax = try CELParser.parse(source).get()
        return CELAnalysis(try CELTypeChecker.check(syntax, in: .faaRule).get())
    }

    @Test("analysis reports responsible ancestors only when read")
    func reportsResponsibleAncestorsOnlyWhenRead() throws {
        let withResponsible = try analysis(of: "responsible == null ? false : responsible.ancestors.exists(a, a.team_id == \"apple\")")
        let withoutResponsible = try analysis(of: "process.ancestors.exists(a, a.team_id == \"apple\")")

        #expect(withResponsible.readsResponsibleAncestors)
        #expect(!withResponsible.readsProcessAncestors)
        #expect(withoutResponsible.readsProcessAncestors)
        #expect(!withoutResponsible.readsResponsibleAncestors)
    }

    @Test("analysis counts an ancestor read in either branch")
    func countsAncestorReadInEitherBranch() throws {
        let result = try analysis(of: "path == \"/a\" ? true : process.ancestors.exists(a, a.path == \"/b\")")

        #expect(result.readsProcessAncestors)
    }

    @Test("analysis lists the variables the expression reads")
    func listsVariablesRead() throws {
        let result = try analysis(of: "path.startsWith(\"/etc\") && process.team_id == \"apple\"")

        #expect(result.variablesRead == [.path, .process])
        #expect(!result.readsProcessAncestors)
    }

    @Test("analysis of a 256-high chain runs on a small stack")
    func analysesDeepChainOnSmallStack() {
        let leaf = CELIR.loadVariable(.path)
        let chain = (0..<Self.chainHeight).reduce(leaf) { accumulated, _ in CELIR.or(accumulated, leaf) }
        let expression = CELTypedExpression(root: chain, type: .bool, constants: CELConstantPool(values: [], stringSets: []), loopSlotCount: 0)
        let box = AnalysisBox()
        let finished = DispatchSemaphore(value: 0)
        let thread = Thread {
            box.analysis = CELAnalysis(expression)
            box.cost = CELCostModel.cost(of: expression)
            finished.signal()
        }
        thread.stackSize = Self.secondaryThreadStackSize
        thread.start()
        finished.wait()

        #expect(box.analysis?.variablesRead == [.path])
        #expect(box.cost == CELCost(fixed: 2 * Self.chainHeight + 1, perAncestor: 0))
    }

    private final class AnalysisBox: @unchecked Sendable {
        var analysis: CELAnalysis?
        var cost: CELCost?
    }
}
