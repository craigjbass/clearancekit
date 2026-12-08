struct CELTreeInterpreter: CELCompiledExpression {
    private let expression: CELTypedExpression

    init(_ expression: CELTypedExpression) {
        self.expression = expression
    }

    var resultType: CELType {
        expression.type
    }

    func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError> {
        guard expression.loopSlotCount >= 0 else {
            return .failure(.internalInvariant(CELEvaluationFailure.negativeLoopSlotCount(expression.loopSlotCount)))
        }
        var evaluation = CELTreeEvaluation(expression: expression, context: context)
        return evaluation.run()
    }
}

private enum CELEvaluationFailure {
    static let missingOperand = "an operator found no operand on the value stack"
    static let unfinishedEvaluation = "the value stack holds more than one result"
    static let constantOutOfRange = "constant index is outside the constant pool"
    static let stringSetOutOfRange = "string set index is outside the constant pool"
    static let loopSlotOutOfRange = "loop slot is outside the loop slot table"
    static let ancestorOutOfRange = "ancestor index is outside the ancestry"
    static let ancestorsOfAncestor = "an ancestor record has no ancestors field"
    static let fieldOfNull = "field access on a null process"

    static func negativeLoopSlotCount(_ count: Int) -> String {
        "negative loop slot count \(count)"
    }

    static func unexpectedOperand(_ value: CELValue, for operation: String) -> String {
        "\(operation) found an operand of the wrong kind: \(value)"
    }
}

private enum CELOperationName {
    static let not = "!"
    static let conditional = "? :"
    static let field = "field access"
    static let ancestors = "ancestors"
    static let comparison = "comparison"
    static let membership = "in"
    static let stringFunction = "string function"
    static let loop = "exists or all"
}

private enum CELLogicalOperator {
    case and
    case or

    var decisiveResult: Bool {
        switch self {
        case .and: return false
        case .or: return true
        }
    }

    var name: String {
        switch self {
        case .and: return "&&"
        case .or: return "||"
        }
    }
}

private enum CELLoopKind {
    case exists
    case all

    var decisiveResult: Bool {
        switch self {
        case .exists: return true
        case .all: return false
        }
    }
}

private enum CELLoopElements {
    case ancestors(CELProcessReference, count: Int)
    case values([CELValue])

    var count: Int {
        switch self {
        case .ancestors(_, let count): return count
        case .values(let values): return values.count
        }
    }

    func element(at index: Int) -> CELValue {
        switch self {
        case .ancestors(let owner, _): return .ancestor(index: index, owner: owner)
        case .values(let values): return values[index]
        }
    }
}

private struct CELLoopState {
    let kind: CELLoopKind
    let slot: Int
    let body: CELIR
    let elements: CELLoopElements
    let nextIndex: Int
    let firstError: CELError?

    func advanced(recording error: CELError? = nil) -> CELLoopState {
        CELLoopState(kind: kind, slot: slot, body: body, elements: elements, nextIndex: nextIndex + 1, firstError: firstError ?? error)
    }
}

private enum CELEvaluationStep {
    case evaluate(CELIR)
    case finishNot
    case finishLogical(CELLogicalOperator, right: CELIR)
    case finishLogicalAfterLeftError(CELLogicalOperator, CELError)
    case finishConditional(whenTrue: CELIR, whenFalse: CELIR)
    case finishField(CELProcessField)
    case finishAncestors
    case finishComparison(CELComparison)
    case finishStringSetMembership(setIndex: Int)
    case finishListMembership
    case finishStringFunction(CELStringFunction)
    case finishNullCheck
    case startLoop(CELLoopKind, slot: Int, body: CELIR)
    case continueLoop(CELLoopState)
}

private typealias CELOutcome = Result<CELValue, CELError>

// The interpreter uses an explicit step stack and value stack, not recursion.
// Typed trees reach the parser height limit (256), and recursion per IR level in a
// Debug build overflows the 512 KB stack of a secondary thread.
//
// The value stack holds outcomes, not values, so that `&&`, `||`, `exists` and `all`
// can apply the CEL rule that a decisive operand wins over an error in the other operand.
private struct CELTreeEvaluation {
    private let expression: CELTypedExpression
    private let context: CELEvaluationContext
    private var pendingSteps: [CELEvaluationStep] = []
    private var outcomes: [CELOutcome] = []
    private var loopSlots: [CELValue]

    init(expression: CELTypedExpression, context: CELEvaluationContext) {
        self.expression = expression
        self.context = context
        self.loopSlots = Array(repeating: .null, count: expression.loopSlotCount)
    }

    mutating func run() -> CELOutcome {
        pendingSteps.append(.evaluate(expression.root))
        while let step = pendingSteps.popLast() {
            perform(step)
        }
        guard outcomes.count <= 1 else {
            return .failure(.evaluationFailed(CELEvaluationFailure.unfinishedEvaluation))
        }
        return popOutcome()
    }

    private mutating func schedule(_ steps: CELEvaluationStep...) {
        pendingSteps.append(contentsOf: steps.reversed())
    }

    private mutating func push(_ outcome: CELOutcome) {
        outcomes.append(outcome)
    }

    private mutating func pushValue(_ value: CELValue) {
        outcomes.append(.success(value))
    }

    private mutating func pushFailure(_ reason: String) {
        outcomes.append(.failure(.evaluationFailed(reason)))
    }

    private mutating func popOutcome() -> CELOutcome {
        outcomes.popLast() ?? .failure(.evaluationFailed(CELEvaluationFailure.missingOperand))
    }

    private mutating func popOperands() -> Result<(left: CELValue, right: CELValue), CELError> {
        let right = popOutcome()
        let left = popOutcome()
        switch (left, right) {
        case (.failure(let error), _), (_, .failure(let error)):
            return .failure(error)
        case (.success(let leftValue), .success(let rightValue)):
            return .success((leftValue, rightValue))
        }
    }

    private mutating func perform(_ step: CELEvaluationStep) {
        switch step {
        case .evaluate(let node): evaluate(node)
        case .finishNot: finishNot()
        case .finishLogical(let logicalOperator, let right): finishLogical(logicalOperator, right: right)
        case .finishLogicalAfterLeftError(let logicalOperator, let leftError): finishLogicalAfterLeftError(logicalOperator, leftError)
        case .finishConditional(let whenTrue, let whenFalse): finishConditional(whenTrue: whenTrue, whenFalse: whenFalse)
        case .finishField(let field): finishField(field)
        case .finishAncestors: finishAncestors()
        case .finishComparison(let comparison): finishComparison(comparison)
        case .finishStringSetMembership(let setIndex): finishStringSetMembership(setIndex: setIndex)
        case .finishListMembership: finishListMembership()
        case .finishStringFunction(let function): finishStringFunction(function)
        case .finishNullCheck: finishNullCheck()
        case .startLoop(let kind, let slot, let body): startLoop(kind, slot: slot, body: body)
        case .continueLoop(let state): continueLoop(state)
        }
    }

    private mutating func evaluate(_ node: CELIR) {
        switch node {
        case .constant(let index):
            loadConstant(at: index)
        case .loadVariable(let variable):
            pushValue(value(of: variable))
        case .loadField(let target, let field):
            schedule(.evaluate(target), .finishField(field))
        case .loadAncestors(let target):
            context.recordAncestorsLoad()
            schedule(.evaluate(target), .finishAncestors)
        case .loadLoopVariable(let slot):
            loadLoopVariable(slot: slot)
        case .not(let operand):
            schedule(.evaluate(operand), .finishNot)
        case .and(let left, let right):
            schedule(.evaluate(left), .finishLogical(.and, right: right))
        case .or(let left, let right):
            schedule(.evaluate(left), .finishLogical(.or, right: right))
        case .conditional(let condition, let whenTrue, let whenFalse):
            schedule(.evaluate(condition), .finishConditional(whenTrue: whenTrue, whenFalse: whenFalse))
        case .compare(let comparison, let left, let right):
            schedule(.evaluate(left), .evaluate(right), .finishComparison(comparison))
        case .inStringSet(let operand, let setIndex):
            schedule(.evaluate(operand), .finishStringSetMembership(setIndex: setIndex))
        case .inList(let operand, let list):
            schedule(.evaluate(operand), .evaluate(list), .finishListMembership)
        case .stringFunction(let function, let receiver, .some(let argument)):
            schedule(.evaluate(receiver), .evaluate(argument), .finishStringFunction(function))
        case .stringFunction(let function, let receiver, .none):
            schedule(.evaluate(receiver), .finishStringFunction(function))
        case .exists(let list, let slot, let body):
            schedule(.evaluate(list), .startLoop(.exists, slot: slot, body: body))
        case .all(let list, let slot, let body):
            schedule(.evaluate(list), .startLoop(.all, slot: slot, body: body))
        case .isNull(let operand):
            schedule(.evaluate(operand), .finishNullCheck)
        }
    }

    // MARK: Loads

    private mutating func loadConstant(at index: Int) {
        guard expression.constants.values.indices.contains(index) else {
            pushFailure(CELEvaluationFailure.constantOutOfRange)
            return
        }
        pushValue(expression.constants.values[index])
    }

    private func value(of variable: CELVariable) -> CELValue {
        switch variable {
        case .path: return .string(context.path)
        case .access: return .accessKind(context.access)
        case .operation: return .string(context.operation)
        case .process: return .process(.process)
        case .responsible: return context.loadResponsible()
        }
    }

    private mutating func loadLoopVariable(slot: Int) {
        guard loopSlots.indices.contains(slot) else {
            pushFailure(CELEvaluationFailure.loopSlotOutOfRange)
            return
        }
        pushValue(loopSlots[slot])
    }

    private mutating func finishField(_ field: CELProcessField) {
        switch popOutcome() {
        case .failure(let error):
            push(.failure(error))
        case .success(.process(let reference)):
            push(processField(field, of: reference))
        case .success(.ancestor(let index, let owner)):
            push(ancestorField(field, index: index, owner: owner))
        case .success(.null):
            pushFailure(CELEvaluationFailure.fieldOfNull)
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.field))
        }
    }

    private func processField(_ field: CELProcessField, of reference: CELProcessReference) -> CELOutcome {
        context.facts(of: reference).flatMap { facts in
            guard field == .ancestors else {
                return Self.stringField(field, of: facts)
            }
            return .success(.ancestorList(reference))
        }
    }

    private func ancestorField(_ field: CELProcessField, index: Int, owner: CELProcessReference) -> CELOutcome {
        context.ancestry(of: owner).flatMap { ancestry in
            guard ancestry.indices.contains(index) else {
                return .failure(.evaluationFailed(CELEvaluationFailure.ancestorOutOfRange))
            }
            return Self.stringField(field, of: ancestry[index])
        }
    }

    private static func stringField(_ field: CELProcessField, of facts: CELProcessFacts) -> CELOutcome {
        switch field {
        case .path: return .success(.string(facts.path))
        case .teamID: return .success(.string(facts.teamID))
        case .signingID: return .success(.string(facts.signingID))
        case .signature: return .success(.string("\(facts.teamID):\(facts.signingID)"))
        case .ancestors: return .failure(.evaluationFailed(CELEvaluationFailure.ancestorsOfAncestor))
        }
    }

    private mutating func finishAncestors() {
        switch popOutcome() {
        case .failure(let error):
            push(.failure(error))
        case .success(.process(let reference)):
            push(context.facts(of: reference).map { _ in .ancestorList(reference) })
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.ancestors))
        }
    }

    // MARK: Logic

    private mutating func finishNot() {
        switch popOutcome() {
        case .failure(let error):
            push(.failure(error))
        case .success(.bool(let operand)):
            pushValue(.bool(!operand))
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.not))
        }
    }

    private mutating func finishLogical(_ logicalOperator: CELLogicalOperator, right: CELIR) {
        switch popOutcome() {
        case .success(.bool(let left)) where left == logicalOperator.decisiveResult:
            pushValue(.bool(logicalOperator.decisiveResult))
        case .success(.bool):
            schedule(.evaluate(right))
        case .failure(let leftError):
            schedule(.evaluate(right), .finishLogicalAfterLeftError(logicalOperator, leftError))
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: logicalOperator.name))
        }
    }

    private mutating func finishLogicalAfterLeftError(_ logicalOperator: CELLogicalOperator, _ leftError: CELError) {
        switch popOutcome() {
        case .success(.bool(let right)) where right == logicalOperator.decisiveResult:
            pushValue(.bool(logicalOperator.decisiveResult))
        case .success(.bool), .failure:
            push(.failure(leftError))
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: logicalOperator.name))
        }
    }

    private mutating func finishConditional(whenTrue: CELIR, whenFalse: CELIR) {
        switch popOutcome() {
        case .failure(let error):
            push(.failure(error))
        case .success(.bool(true)):
            schedule(.evaluate(whenTrue))
        case .success(.bool(false)):
            schedule(.evaluate(whenFalse))
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.conditional))
        }
    }

    private mutating func finishNullCheck() {
        switch popOutcome() {
        case .failure(let error):
            push(.failure(error))
        case .success(.null):
            pushValue(.bool(true))
        case .success:
            pushValue(.bool(false))
        }
    }

    // MARK: Comparison and membership

    private mutating func finishComparison(_ comparison: CELComparison) {
        push(popOperands().flatMap { operands in
            Self.compare(comparison, operands.left, operands.right)
        })
    }

    private static func compare(_ comparison: CELComparison, _ left: CELValue, _ right: CELValue) -> CELOutcome {
        switch (comparison, left, right) {
        case (.equal, _, _):
            return .success(.bool(left == right))
        case (.notEqual, _, _):
            return .success(.bool(left != right))
        case (_, .int(let leftInteger), .int(let rightInteger)):
            return .success(.bool(order(comparison, leftInteger, rightInteger)))
        case (_, .string(let leftString), .string(let rightString)):
            return .success(.bool(order(comparison, leftString, rightString)))
        default:
            return .failure(.evaluationFailed(CELEvaluationFailure.unexpectedOperand(left, for: CELOperationName.comparison)))
        }
    }

    private static func order<Operand: Comparable>(_ comparison: CELComparison, _ left: Operand, _ right: Operand) -> Bool {
        switch comparison {
        case .equal: return left == right
        case .notEqual: return left != right
        case .less: return left < right
        case .lessOrEqual: return left <= right
        case .greater: return left > right
        case .greaterOrEqual: return left >= right
        }
    }

    private mutating func finishStringSetMembership(setIndex: Int) {
        let operand = popOutcome()
        guard expression.constants.stringSets.indices.contains(setIndex) else {
            pushFailure(CELEvaluationFailure.stringSetOutOfRange)
            return
        }
        switch operand {
        case .failure(let error):
            push(.failure(error))
        case .success(.string(let text)):
            pushValue(.bool(expression.constants.stringSets[setIndex].contains(text)))
        case .success(let value):
            pushFailure(CELEvaluationFailure.unexpectedOperand(value, for: CELOperationName.membership))
        }
    }

    private mutating func finishListMembership() {
        push(popOperands().flatMap { operands in
            guard case .list(let items) = operands.right else {
                return .failure(.evaluationFailed(CELEvaluationFailure.unexpectedOperand(operands.right, for: CELOperationName.membership)))
            }
            return .success(.bool(items.contains(operands.left)))
        })
    }

    // MARK: String functions

    private mutating func finishStringFunction(_ function: CELStringFunction) {
        switch function {
        case .size:
            push(popOutcome().flatMap(Self.size))
        case .startsWith, .endsWith, .contains:
            push(popOperands().flatMap { operands in
                Self.test(function, operands.left, operands.right)
            })
        }
    }

    private static func size(of operand: CELValue) -> CELOutcome {
        guard case .string(let text) = operand else {
            return .failure(.evaluationFailed(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.stringFunction)))
        }
        return .success(.int(Int64(text.unicodeScalars.count)))
    }

    private static func test(_ function: CELStringFunction, _ receiver: CELValue, _ argument: CELValue) -> CELOutcome {
        guard case .string(let text) = receiver, case .string(let part) = argument else {
            return .failure(.evaluationFailed(CELEvaluationFailure.unexpectedOperand(receiver, for: CELOperationName.stringFunction)))
        }
        switch function {
        case .startsWith: return .success(.bool(text.hasPrefix(part)))
        case .endsWith: return .success(.bool(text.hasSuffix(part)))
        case .contains: return .success(.bool(part.isEmpty || text.contains(part)))
        case .size: return size(of: receiver)
        }
    }

    // MARK: Loops

    private mutating func startLoop(_ kind: CELLoopKind, slot: Int, body: CELIR) {
        guard loopSlots.indices.contains(slot) else {
            _ = popOutcome()
            pushFailure(CELEvaluationFailure.loopSlotOutOfRange)
            return
        }
        switch loopElements(of: popOutcome()) {
        case .failure(let error):
            push(.failure(error))
        case .success(let elements):
            advanceLoop(CELLoopState(kind: kind, slot: slot, body: body, elements: elements, nextIndex: 0, firstError: nil))
        }
    }

    private func loopElements(of list: CELOutcome) -> Result<CELLoopElements, CELError> {
        switch list {
        case .failure(let error):
            return .failure(error)
        case .success(.list(let values)):
            return .success(.values(values))
        case .success(.ancestorList(let owner)):
            return context.ancestry(of: owner).map { ancestry in .ancestors(owner, count: ancestry.count) }
        case .success(let operand):
            return .failure(.evaluationFailed(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.loop)))
        }
    }

    private mutating func advanceLoop(_ state: CELLoopState) {
        guard state.nextIndex < state.elements.count else {
            finishLoop(state)
            return
        }
        loopSlots[state.slot] = state.elements.element(at: state.nextIndex)
        schedule(.evaluate(state.body), .continueLoop(state))
    }

    private mutating func continueLoop(_ state: CELLoopState) {
        switch popOutcome() {
        case .success(.bool(let iteration)) where iteration == state.kind.decisiveResult:
            pushValue(.bool(state.kind.decisiveResult))
        case .success(.bool):
            advanceLoop(state.advanced())
        case .failure(let error):
            advanceLoop(state.advanced(recording: error))
        case .success(let operand):
            pushFailure(CELEvaluationFailure.unexpectedOperand(operand, for: CELOperationName.loop))
        }
    }

    private mutating func finishLoop(_ state: CELLoopState) {
        guard let firstError = state.firstError else {
            pushValue(.bool(!state.kind.decisiveResult))
            return
        }
        push(.failure(firstError))
    }
}
