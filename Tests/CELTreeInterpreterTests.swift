import Foundation
import Testing

@Suite("CEL tree interpreter")
struct CELTreeInterpreterTests {
    private static let editor = CELProcessFacts(path: "/usr/bin/vim", teamID: "apple", signingID: "com.apple.vim")
    private static let launchd = CELProcessFacts(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd")
    private static let shell = CELProcessFacts(path: "/bin/zsh", teamID: "apple", signingID: "com.apple.zsh")
    private static let unsignedTool = CELProcessFacts(path: "/tmp/tool", teamID: "", signingID: "")
    private static let secondaryThreadStackSize = 512 * 1024

    private static let falseIndex = 0
    private static let trueIndex = 1
    private static let shellPathIndex = 2
    private static let pool = CELConstantPool(values: [.bool(false), .bool(true), .string("/bin/zsh")], stringSets: [])
    private static let responsiblePathRead = CELIR.loadField(.loadVariable(.responsible), .path)
    private static let failingCondition = CELIR.compare(.equal, responsiblePathRead, .loadVariable(.path))

    private final class FakeAncestryProvider {
        private let ancestry: [CELProcessFacts]
        private(set) var callCount = 0

        init(_ ancestry: [CELProcessFacts]) {
            self.ancestry = ancestry
        }

        func ancestors() -> [CELProcessFacts] {
            callCount += 1
            return ancestry
        }
    }

    private final class EvaluationOutcomeBox: @unchecked Sendable {
        var outcomes: [Result<CELValue, CELError>] = []
    }

    private func compile(_ source: String) throws -> CELTreeInterpreter {
        let syntax = try CELParser.parse(source).get()
        return CELTreeInterpreter(try CELTypeChecker.check(syntax, in: .faaRule).get())
    }

    private func interpreter(_ root: CELIR, loopSlotCount: Int = 0) -> CELTreeInterpreter {
        CELTreeInterpreter(CELTypedExpression(root: root, type: .bool, constants: Self.pool, loopSlotCount: loopSlotCount))
    }

    private func context(
        process: CELProcessFacts = editor,
        processAncestors: FakeAncestryProvider = FakeAncestryProvider([]),
        responsible: CELProcessFacts? = nil,
        responsibleAncestors: FakeAncestryProvider = FakeAncestryProvider([])
    ) -> CELEvaluationContext {
        CELEvaluationContext(
            path: "/etc/hosts",
            access: .write,
            operation: "rename",
            process: process,
            processAncestors: processAncestors.ancestors,
            responsible: { responsible },
            responsibleAncestors: responsibleAncestors.ancestors
        )
    }

    private func isEvaluationFailure(_ outcome: Result<CELValue, CELError>) -> Bool {
        guard case .failure(.evaluationFailed) = outcome else { return false }
        return true
    }

    private func constant(_ index: Int) -> CELIR {
        .constant(index: index)
    }

    @Test("a negative loop slot count gives internalInvariant")
    func negativeLoopSlotCount() {
        let expression = CELTypedExpression(
            root: .constant(index: 0),
            type: .bool,
            constants: CELConstantPool(values: [.bool(true)], stringSets: []),
            loopSlotCount: -1
        )
        #expect(CELTreeInterpreter(expression).evaluate(context()) == .failure(.internalInvariant("negative loop slot count -1")))
    }

    @Test("returns ALLOW when the signature is in the literal set")
    func allowsSignatureInLiteralSet() throws {
        let rule = try compile(#"process.signature in ["X:Y", "apple:com.apple.vim"] ? ALLOW : DENY"#)
        #expect(rule.evaluate(context()) == .success(.decision(.allow)))
    }

    @Test("returns DENY when the signature is not in the literal set")
    func deniesSignatureOutsideLiteralSet() throws {
        let rule = try compile(#"process.signature in ["X:Y"] ? ALLOW : DENY"#)
        #expect(rule.evaluate(context()) == .success(.decision(.deny)))
    }

    @Test("false && error is false, and error && false is also false")
    func andWithErrorAndFalseIsFalse() {
        #expect(interpreter(.and(constant(Self.falseIndex), Self.failingCondition)).evaluate(context()) == .success(.bool(false)))
        #expect(interpreter(.and(Self.failingCondition, constant(Self.falseIndex))).evaluate(context()) == .success(.bool(false)))
    }

    @Test("true && error and error && true are errors")
    func andWithErrorAndTrueIsError() {
        #expect(isEvaluationFailure(interpreter(.and(constant(Self.trueIndex), Self.failingCondition)).evaluate(context())))
        #expect(isEvaluationFailure(interpreter(.and(Self.failingCondition, constant(Self.trueIndex))).evaluate(context())))
    }

    @Test("true || error is true, and error || true is also true")
    func orWithErrorAndTrueIsTrue() {
        #expect(interpreter(.or(constant(Self.trueIndex), Self.failingCondition)).evaluate(context()) == .success(.bool(true)))
        #expect(interpreter(.or(Self.failingCondition, constant(Self.trueIndex))).evaluate(context()) == .success(.bool(true)))
    }

    @Test("false || error and error || false are errors")
    func orWithErrorAndFalseIsError() {
        #expect(isEvaluationFailure(interpreter(.or(constant(Self.falseIndex), Self.failingCondition)).evaluate(context())))
        #expect(isEvaluationFailure(interpreter(.or(Self.failingCondition, constant(Self.falseIndex))).evaluate(context())))
    }

    @Test("a field read on a null responsible process is an evaluation failure")
    func fieldOnNullResponsibleFails() {
        let rule = interpreter(Self.failingCondition)
        #expect(isEvaluationFailure(rule.evaluate(context())))
    }

    @Test("responsible == null selects the null branch when no responsible process is known")
    func nullResponsibleSelectsNullBranch() throws {
        let rule = try compile(#"responsible == null ? DENY : (responsible.team_id == "apple" ? ALLOW : DENY)"#)
        #expect(rule.evaluate(context()) == .success(.decision(.deny)))
        #expect(rule.evaluate(context(responsible: Self.launchd)) == .success(.decision(.allow)))
    }

    @Test("reads ancestry zero times when the taken branch does not read ancestors")
    func doesNotReadAncestryOnUntakenBranch() throws {
        let rule = try compile(#"process.team_id == "apple" ? ALLOW : (process.ancestors.exists(a, a.team_id == "apple") ? ALLOW : DENY)"#)
        let processAncestors = FakeAncestryProvider([Self.launchd])
        let responsibleAncestors = FakeAncestryProvider([Self.launchd])
        let outcome = rule.evaluate(context(processAncestors: processAncestors, responsible: Self.shell, responsibleAncestors: responsibleAncestors))
        #expect(outcome == .success(.decision(.allow)))
        #expect(processAncestors.callCount == 0)
        #expect(responsibleAncestors.callCount == 0)
    }

    @Test("reads ancestry one time when exists runs over two ancestors")
    func readsAncestryOneTime() throws {
        let rule = try compile(#"process.ancestors.exists(a, a.path == "/nowhere") || process.ancestors.exists(b, b.path == "/sbin/launchd")"#)
        let processAncestors = FakeAncestryProvider([Self.shell, Self.launchd])
        #expect(rule.evaluate(context(processAncestors: processAncestors)) == .success(.bool(true)))
        #expect(processAncestors.callCount == 1)
    }

    @Test("exists returns true on the first match and stops")
    func existsStopsOnFirstMatch() throws {
        let rule = try compile(#"process.ancestors.exists(a, a.path == "/bin/zsh" ? true : (responsible != null ? responsible.ancestors.exists(r, r.path == "/nowhere") : false))"#)
        let processAncestors = FakeAncestryProvider([Self.shell, Self.launchd])
        let responsibleAncestors = FakeAncestryProvider([Self.launchd])
        let outcome = rule.evaluate(context(processAncestors: processAncestors, responsible: Self.launchd, responsibleAncestors: responsibleAncestors))
        #expect(outcome == .success(.bool(true)))
        #expect(responsibleAncestors.callCount == 0)
    }

    @Test("exists is false when no ancestor matches")
    func existsIsFalseWithoutMatch() throws {
        let rule = try compile(#"process.ancestors.exists(a, a.path == "/nowhere")"#)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.shell, Self.launchd]))) == .success(.bool(false)))
    }

    @Test("exists is true when one iteration errors and another is true")
    func existsIgnoresErrorWhenAnotherIterationIsTrue() {
        let body = CELIR.conditional(.compare(.equal, .loadField(.loadLoopVariable(slot: 0), .path), constant(Self.shellPathIndex)), constant(Self.trueIndex), Self.failingCondition)
        let rule = interpreter(.exists(list: .loadAncestors(.loadVariable(.process)), slot: 0, body: body), loopSlotCount: 1)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.launchd, Self.shell]))) == .success(.bool(true)))
    }

    @Test("exists is an error when one iteration errors and no iteration is true")
    func existsReturnsErrorWithoutTrueIteration() {
        let body = CELIR.conditional(.compare(.equal, .loadField(.loadLoopVariable(slot: 0), .path), constant(Self.shellPathIndex)), constant(Self.falseIndex), Self.failingCondition)
        let rule = interpreter(.exists(list: .loadAncestors(.loadVariable(.process)), slot: 0, body: body), loopSlotCount: 1)
        let outcome = rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.launchd, Self.shell])))
        #expect(isEvaluationFailure(outcome))
    }

    @Test("all is false when one iteration errors and another is false")
    func allIgnoresErrorWhenAnotherIterationIsFalse() {
        let body = CELIR.conditional(.compare(.equal, .loadField(.loadLoopVariable(slot: 0), .path), constant(Self.shellPathIndex)), constant(Self.falseIndex), Self.failingCondition)
        let rule = interpreter(.all(list: .loadAncestors(.loadVariable(.process)), slot: 0, body: body), loopSlotCount: 1)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.launchd, Self.shell]))) == .success(.bool(false)))
    }

    @Test("all over an empty ancestor list is true")
    func allOverEmptyListIsTrue() throws {
        let rule = try compile(#"process.ancestors.all(a, a.team_id == "apple")"#)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([]))) == .success(.bool(true)))
    }

    @Test("all is false when one ancestor does not match")
    func allIsFalseWhenOneAncestorFails() throws {
        let rule = try compile(#"process.ancestors.all(a, a.team_id == "apple")"#)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.shell, Self.unsignedTool]))) == .success(.bool(false)))
    }

    @Test("outer loop variable is still readable after an inner loop finishes")
    func outerVariableSurvivesInnerLoop() throws {
        let rule = try compile(#"process.ancestors.exists(a, process.ancestors.all(b, b.path != "") && a.path == "/sbin/launchd")"#)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.shell, Self.launchd]))) == .success(.bool(true)))
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.shell]))) == .success(.bool(false)))
    }

    @Test("exists runs over a literal list")
    func existsOverLiteralList() throws {
        let rule = try compile(#"["/etc", "/usr"].exists(prefix, path.startsWith(prefix))"#)
        #expect(rule.evaluate(context()) == .success(.bool(true)))
    }

    @Test("signature field is team_id + ':' + signing_id")
    func signatureJoinsTeamAndSigningIdentifiers() throws {
        let rule = try compile(#"process.signature == "apple:com.apple.vim" && process.ancestors.exists(a, a.signature == "apple:com.apple.xpc.launchd")"#)
        #expect(rule.evaluate(context(processAncestors: FakeAncestryProvider([Self.launchd]))) == .success(.bool(true)))
    }

    @Test("signature of an unsigned process is a single colon")
    func signatureOfUnsignedProcess() throws {
        let rule = try compile(#"process.signature == ":" && process.team_id == """#)
        #expect(rule.evaluate(context(process: Self.unsignedTool)) == .success(.bool(true)))
    }

    @Test("reads path, access and operation from the context")
    func readsContextVariables() throws {
        let rule = try compile(#"path == "/etc/hosts" && access == WRITE && operation == "rename" && process.path == "/usr/bin/vim""#)
        #expect(rule.evaluate(context()) == .success(.bool(true)))
    }

    @Test("string functions test prefix, suffix and substring")
    func stringFunctions() throws {
        let rule = try compile(#"path.startsWith("/etc") && path.endsWith("hosts") && path.contains("c/h") && !path.contains("passwd")"#)
        #expect(rule.evaluate(context()) == .success(.bool(true)))
    }

    @Test("size counts code points, not characters")
    func sizeCountsCodePoints() throws {
        let rule = try compile(#"size("é") == 2 && "/etc".size() == 4"#)
        #expect(rule.evaluate(context()) == .success(.bool(true)))
    }

    @Test("orders integers and strings")
    func ordersIntegersAndStrings() throws {
        let rule = try compile(#"size(path) > 3 && size(path) <= 10 && -1 < 0 && "a" < "b" && "b" >= "b" && path != "/""#)
        #expect(rule.evaluate(context()) == .success(.bool(true)))
    }

    @Test("in tests membership of a literal list of integers and decisions")
    func membershipInLiteralLists() throws {
        let rule = try compile(#"size(path) in [1, 10] && !(size(path) in [2, 3]) && (ALLOW in [DENY, ALLOW])"#)
        #expect(rule.evaluate(context()) == .success(.bool(true)))
    }

    @Test("evaluates a 256-term || chain and a nested conditional near the height limit on a 512 KB stack")
    func evaluatesTallExpressionsOnSmallStack() throws {
        let chain = Array(repeating: "false", count: CELParser.maximumExpressionHeight - 1).joined(separator: " || ") + " || true"
        let conditionalCount = CELParser.maximumNestingDepth - 4
        let innerChainTerms = CELParser.maximumExpressionHeight - conditionalCount - 8
        let innerChain = Array(repeating: "false", count: innerChainTerms - 1).joined(separator: " || ") + " || true"
        let conditional = String(repeating: "false ? false : ", count: conditionalCount) + "(\(innerChain))"
        let rules = [try compile(chain), try compile(conditional)]
        let box = EvaluationOutcomeBox()
        let finished = DispatchSemaphore(value: 0)
        let thread = Thread {
            let context = CELEvaluationContext(
                path: "/etc/hosts",
                access: .read,
                operation: "open",
                process: Self.editor,
                processAncestors: { [] },
                responsible: { nil },
                responsibleAncestors: { [] }
            )
            box.outcomes = rules.map { $0.evaluate(context) }
            finished.signal()
        }
        thread.stackSize = Self.secondaryThreadStackSize
        thread.start()
        finished.wait()
        #expect(box.outcomes == [.success(.bool(true)), .success(.bool(true))])
    }

    private func volatility(
        of source: String,
        responsible: CELProcessFacts? = nil,
        processAncestors: [CELProcessFacts] = []
    ) throws -> CELInputVolatility {
        let evaluationContext = context(
            processAncestors: FakeAncestryProvider(processAncestors),
            responsible: responsible
        )
        _ = try compile(source).evaluate(evaluationContext)
        return evaluationContext.inputVolatility
    }

    @Test("a signature-only rule reads only stable inputs")
    func signatureOnlyRuleIsStable() throws {
        #expect(try volatility(of: #"process.signature in ["T:a"] ? ALLOW : DENY"#) == .stableOnly)
    }

    @Test("path, access, operation and process fields are stable inputs")
    func directInputsAreStable() throws {
        let source = #"(path.startsWith("/p") && access == READ && operation == "open" && process.path == "/bin/x" && process.team_id == "T" && process.signing_id == "a") ? ALLOW : DENY"#
        #expect(try volatility(of: source) == .stableOnly)
    }

    @Test(
        "a taken branch that reads responsible records a volatile read",
        arguments: [
            "responsible == null ? DENY : ALLOW",
            #"responsible == null ? DENY : (responsible.team_id == "T" ? ALLOW : DENY)"#
        ]
    )
    func responsibleReadIsVolatile(source: String) throws {
        #expect(try volatility(of: source) == .readsVolatileInput)
        #expect(try volatility(of: source, responsible: Self.shell) == .readsVolatileInput)
    }

    @Test("a taken branch that reads process ancestors records a volatile read")
    func ancestorsReadIsVolatile() throws {
        let source = #"process.ancestors.exists(a, a.team_id == "T") ? ALLOW : DENY"#
        #expect(try volatility(of: source, processAncestors: [Self.launchd]) == .readsVolatileInput)
    }

    @Test("an exists over an empty ancestor list still records a volatile read")
    func emptyAncestorsReadIsVolatile() throws {
        let source = #"process.ancestors.exists(a, a.team_id == "T") ? ALLOW : DENY"#
        #expect(try volatility(of: source, processAncestors: []) == .readsVolatileInput)
    }

    @Test("an untaken branch that reads responsible stays stable")
    func untakenBranchStaysStable() throws {
        #expect(try volatility(of: "false ? (responsible == null ? DENY : ALLOW) : ALLOW") == .stableOnly)
    }

    @Test(
        "a short-circuited operand that reads responsible stays stable",
        arguments: [
            "(false && responsible == null) ? DENY : ALLOW",
            "(true || responsible == null) ? ALLOW : DENY"
        ]
    )
    func shortCircuitedOperandStaysStable(source: String) throws {
        #expect(try volatility(of: source) == .stableOnly)
    }

    @Test("startRuleEvaluation keeps a volatile read")
    func startRuleEvaluationKeepsVolatileRead() throws {
        let evaluationContext = context()
        _ = try compile("responsible == null ? DENY : ALLOW").evaluate(evaluationContext)
        evaluationContext.startRuleEvaluation()
        #expect(evaluationContext.inputVolatility == .readsVolatileInput)
    }
}
