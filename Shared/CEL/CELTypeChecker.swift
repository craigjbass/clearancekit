struct CELTypeChecker {
    static func check(_ syntax: CELSyntax, in environment: CELEnvironment) -> Result<CELTypedExpression, CELError> {
        var state = CELTypeCheckerState(environment: environment)
        do throws(CELError) {
            return .success(try state.run(syntax))
        } catch {
            return .failure(error)
        }
    }
}

private enum CELUnsupportedFeature {
    static let functions: Set<String> = ["matches", "matches_glob", "map", "filter"]
    static let negatedExpression = "negation of an expression that is not an integer literal"
    static let nonConstantListItem = "list item that is not a constant"
    static let emptyListLiteral = "empty list literal"
    static let macroVariableExpression = "macro variable that is not an identifier"

    static func shadowedName(_ name: String) -> String {
        "macro variable that shadows \(name)"
    }

    static func equality(on type: CELType) -> String {
        "equality on \(type)"
    }

    static func macroTarget(_ function: String, on type: CELType) -> String {
        "\(function) on \(type): the target must be a list"
    }
}

private enum CELFunctionName {
    static let startsWith = "startsWith"
    static let endsWith = "endsWith"
    static let contains = "contains"
    static let size = "size"
    static let exists = "exists"
    static let all = "all"
}

private enum CELMacro {
    case exists
    case all
}

private enum CELLogicalOperator {
    case and
    case or
}

private enum CELListLiteralItems {
    case allStringLiterals([String])
    case mixed
}

private enum CELNullCheckOperand {
    case declaredNullableVariable
    case expression
}

private enum CELNarrowedBranch {
    case whenTrue
    case whenFalse
}

private struct CELNarrowing {
    let variable: CELVariable
    let branch: CELNarrowedBranch
}

private struct CELLoopVariable {
    let slot: Int
    let type: CELType
}

struct CELActiveLoop {
    let list: CELIR
    let slot: Int
}

struct CELLoweredNode {
    let ir: CELIR
    let type: CELType
}

private enum CELInvariantMessage {
    static let emptyValueStack = "type checker value stack is empty"
    static let shortValueStack = "type checker value stack has fewer than two values"
    static let noActiveLoop = "type checker has no active loop"
}

struct CELLoweredValueStack {
    private var nodes: [CELLoweredNode] = []

    mutating func push(_ node: CELLoweredNode) {
        nodes.append(node)
    }

    mutating func pop() throws(CELError) -> CELLoweredNode {
        guard let node = nodes.popLast() else {
            throw CELError.internalInvariant(CELInvariantMessage.emptyValueStack)
        }
        return node
    }

    func topType() throws(CELError) -> CELType {
        guard let node = nodes.last else {
            throw CELError.internalInvariant(CELInvariantMessage.emptyValueStack)
        }
        return node.type
    }

    func belowTopType() throws(CELError) -> CELType {
        guard nodes.count >= 2 else {
            throw CELError.internalInvariant(CELInvariantMessage.shortValueStack)
        }
        return nodes[nodes.count - 2].type
    }
}

struct CELActiveLoopStack {
    private var loops: [CELActiveLoop] = []

    mutating func push(_ loop: CELActiveLoop) {
        loops.append(loop)
    }

    mutating func pop() throws(CELError) -> CELActiveLoop {
        guard let loop = loops.popLast() else {
            throw CELError.internalInvariant(CELInvariantMessage.noActiveLoop)
        }
        return loop
    }
}

private enum CELCheckStep {
    case lower(CELSyntax)
    case requireType(CELType, CELSourceLocation)
    case requireEquality(CELSourceLocation)
    case requireOrdering(CELSourceLocation)
    case requireOperandType(CELSourceLocation)
    case requireListOfOperandType(CELSourceLocation)
    case enterNarrowing(CELVariable)
    case exitNarrowing(CELVariable)
    case enterLoop(CELMacro, variable: String, CELSourceLocation)
    case exitLoop(CELMacro, variable: String)
    case buildSelect(field: String, CELSourceLocation)
    case buildStringFunction(CELStringFunction)
    case buildNot
    case buildLogical(CELLogicalOperator)
    case buildComparison(CELComparison)
    case buildNullCheck(CELComparison, CELNullCheckOperand, CELSourceLocation)
    case buildStringSetMembership(Set<String>)
    case buildListMembership
    case buildConditional(CELSourceLocation)
}

// The checker uses an explicit step stack and value stack, not recursion.
// Typed trees reach the parser height limit (256) plus the nesting limit, and
// recursive lowering in a Debug build needs about 3.5 KB of stack per tree level,
// which overflows the 512 KB stack of a secondary thread.
//
// Every build step pops only the values that the steps scheduled before it pushed.
// The stack types still return an invariant error, so a scheduling fault cannot trap.
private struct CELTypeCheckerState {
    private static let macroArgumentCount = 2

    private let environment: CELEnvironment
    private var constants = CELConstantPool(values: [], stringSets: [])
    private var loopSlotCount = 0
    private var pendingSteps: [CELCheckStep] = []
    private var values = CELLoweredValueStack()
    private var activeLoops = CELActiveLoopStack()
    private var loopVariables: [String: CELLoopVariable] = [:]
    private var narrowedVariables: Set<CELVariable> = []

    init(environment: CELEnvironment) {
        self.environment = environment
    }

    mutating func run(_ syntax: CELSyntax) throws(CELError) -> CELTypedExpression {
        pendingSteps = [.lower(syntax)]
        while let step = pendingSteps.popLast() {
            try perform(step)
        }
        let root = try popValue()
        return CELTypedExpression(root: root.ir, type: root.type, constants: constants, loopSlotCount: loopSlotCount)
    }

    private mutating func schedule(_ steps: [CELCheckStep]) {
        pendingSteps.append(contentsOf: steps.reversed())
    }

    private mutating func push(_ ir: CELIR, _ type: CELType) {
        values.push(CELLoweredNode(ir: ir, type: type))
    }

    private mutating func popValue() throws(CELError) -> CELLoweredNode {
        try values.pop()
    }

    private mutating func pushConstant(_ constant: CELConstantDeclaration) {
        constants.values.append(constant.value)
        push(.constant(index: constants.values.count - 1), constant.type)
    }

    private mutating func perform(_ step: CELCheckStep) throws(CELError) {
        switch step {
        case .lower(let syntax): try lower(syntax)
        case .requireType(let expected, let location): try requireType(expected, at: location)
        case .requireEquality(let location): try requireEquality(at: location)
        case .requireOrdering(let location): try requireOrdering(at: location)
        case .requireOperandType(let location): try requireType(try values.belowTopType(), at: location)
        case .requireListOfOperandType(let location): try requireType(.list(try values.belowTopType()), at: location)
        case .enterNarrowing(let variable): narrowedVariables.insert(variable)
        case .exitNarrowing(let variable): narrowedVariables.remove(variable)
        case .enterLoop(let macro, let name, let location): try enterLoop(macro, variable: name, at: location)
        case .exitLoop(let macro, let name): try exitLoop(macro, variable: name)
        case .buildSelect(let field, let location): try buildSelect(field: field, at: location)
        case .buildStringFunction(let function): try buildStringFunction(function)
        case .buildNot: push(.not(try popValue().ir), .bool)
        case .buildLogical(let logicalOperator): try buildLogical(logicalOperator)
        case .buildComparison(let comparison): try buildComparison(comparison)
        case .buildNullCheck(let comparison, let operand, let location): try buildNullCheck(comparison, operand, at: location)
        case .buildStringSetMembership(let strings): try buildStringSetMembership(strings)
        case .buildListMembership: try buildListMembership()
        case .buildConditional(let location): try buildConditional(at: location)
        }
    }

    private mutating func lower(_ syntax: CELSyntax) throws(CELError) {
        switch syntax {
        case .literal(let literal, _):
            pushConstant(Self.constant(of: literal))
        case .identifier(let name, let location):
            try lowerIdentifier(name, at: location)
        case .select(let target, let field, let location):
            schedule([.lower(target), .buildSelect(field: field, location)])
        case .call(let target, let function, let arguments, let location):
            try scheduleCall(target, function: function, arguments: arguments, at: location)
        case .list(let items, let location):
            try lowerListLiteral(items, at: location)
        case .unary(let unaryOperator, let operand, let location):
            try scheduleUnary(unaryOperator, operand, at: location)
        case .binary(let binaryOperator, let left, let right, _):
            try scheduleBinary(binaryOperator, left, right)
        case .conditional(let condition, let whenTrue, let whenFalse, _):
            scheduleConditional(condition, whenTrue, whenFalse)
        }
    }

    // MARK: Type requirements

    private func requireType(_ expected: CELType, at location: CELSourceLocation) throws(CELError) {
        let found = try values.topType()
        guard found == expected else {
            throw CELError.typeMismatch(expected: expected, found: found, location)
        }
    }

    private func requireEquality(at location: CELSourceLocation) throws(CELError) {
        let found = try values.topType()
        guard Self.supportsEquality(found) else {
            throw CELError.unsupportedFeature(CELUnsupportedFeature.equality(on: found), location)
        }
    }

    private func requireOrdering(at location: CELSourceLocation) throws(CELError) {
        let found = try values.topType()
        guard found == .int || found == .string else {
            throw CELError.typeMismatch(expected: .int, found: found, location)
        }
    }

    private static func supportsEquality(_ type: CELType) -> Bool {
        switch type {
        case .bool, .int, .string, .decision, .accessKind: return true
        case .null, .process, .ancestor, .list, .nullable: return false
        }
    }

    // MARK: Names

    private mutating func lowerIdentifier(_ name: String, at location: CELSourceLocation) throws(CELError) {
        if let loopVariable = loopVariables[name] {
            push(.loadLoopVariable(slot: loopVariable.slot), loopVariable.type)
            return
        }
        if let declaration = environment.variables[name] {
            push(.loadVariable(declaration.variable), narrowedType(of: declaration))
            return
        }
        guard let constant = environment.constants[name] else {
            throw CELError.unknownIdentifier(name, location)
        }
        pushConstant(constant)
    }

    private func narrowedType(of declaration: CELVariableDeclaration) -> CELType {
        guard narrowedVariables.contains(declaration.variable), case .nullable(let wrapped) = declaration.type else {
            return declaration.type
        }
        return wrapped
    }

    private mutating func buildSelect(field name: String, at location: CELSourceLocation) throws(CELError) {
        let record = try popValue()
        guard record.type == .process || record.type == .ancestor else {
            throw CELError.typeMismatch(expected: .process, found: record.type, location)
        }
        guard let field = environment.processFields[name] else {
            throw CELError.unknownField(name, location)
        }
        guard field == .ancestors else {
            push(.loadField(record.ir, field), .string)
            return
        }
        guard record.type == .process else {
            throw CELError.unknownField(name, location)
        }
        push(.loadAncestors(record.ir), .list(.ancestor))
    }

    // MARK: Calls

    private mutating func scheduleCall(_ target: CELSyntax?, function: String, arguments: [CELSyntax], at location: CELSourceLocation) throws(CELError) {
        guard !CELUnsupportedFeature.functions.contains(function) else {
            throw CELError.unsupportedFeature(function, location)
        }
        guard let target else {
            try scheduleGlobalCall(function, arguments: arguments, at: location)
            return
        }
        switch function {
        case CELFunctionName.startsWith:
            try scheduleStringFunction(.startsWith, receiver: target, arguments: arguments, at: location)
        case CELFunctionName.endsWith:
            try scheduleStringFunction(.endsWith, receiver: target, arguments: arguments, at: location)
        case CELFunctionName.contains:
            try scheduleStringFunction(.contains, receiver: target, arguments: arguments, at: location)
        case CELFunctionName.size:
            try scheduleStringFunction(.size, receiver: target, arguments: arguments, at: location)
        case CELFunctionName.exists:
            try scheduleMacro(.exists, target, arguments: arguments, at: location)
        case CELFunctionName.all:
            try scheduleMacro(.all, target, arguments: arguments, at: location)
        default:
            throw CELError.unknownFunction(function, location)
        }
    }

    private mutating func scheduleGlobalCall(_ function: String, arguments: [CELSyntax], at location: CELSourceLocation) throws(CELError) {
        guard function == CELFunctionName.size, arguments.count == 1, let operand = arguments.first else {
            throw CELError.unknownFunction(function, location)
        }
        try scheduleStringFunction(.size, receiver: operand, arguments: [], at: location)
    }

    private mutating func scheduleStringFunction(_ function: CELStringFunction, receiver: CELSyntax, arguments: [CELSyntax], at location: CELSourceLocation) throws(CELError) {
        let receiverSteps: [CELCheckStep] = [.lower(receiver), .requireType(.string, Self.location(of: receiver))]
        switch function {
        case .size:
            guard arguments.isEmpty else {
                throw CELError.unknownFunction(CELFunctionName.size, location)
            }
            schedule(receiverSteps + [.buildStringFunction(.size)])
        case .startsWith, .endsWith, .contains:
            guard arguments.count == 1, let argument = arguments.first else {
                throw CELError.unknownFunction("\(function)", location)
            }
            let argumentSteps: [CELCheckStep] = [.lower(argument), .requireType(.string, Self.location(of: argument))]
            schedule(receiverSteps + argumentSteps + [.buildStringFunction(function)])
        }
    }

    private mutating func buildStringFunction(_ function: CELStringFunction) throws(CELError) {
        switch function {
        case .size:
            push(.stringFunction(.size, try popValue().ir, nil), .int)
        case .startsWith, .endsWith, .contains:
            let argument = try popValue()
            let receiver = try popValue()
            push(.stringFunction(function, receiver.ir, argument.ir), .bool)
        }
    }

    private mutating func scheduleMacro(_ macro: CELMacro, _ target: CELSyntax, arguments: [CELSyntax], at location: CELSourceLocation) throws(CELError) {
        guard arguments.count == Self.macroArgumentCount else {
            throw CELError.unknownFunction("\(macro)", location)
        }
        guard case .identifier(let name, let nameLocation) = arguments[0] else {
            throw CELError.unsupportedFeature(CELUnsupportedFeature.macroVariableExpression, Self.location(of: arguments[0]))
        }
        guard !environment.isDeclared(name), loopVariables[name] == nil else {
            throw CELError.unsupportedFeature(CELUnsupportedFeature.shadowedName(name), nameLocation)
        }
        let body = arguments[1]
        schedule([
            .lower(target),
            .enterLoop(macro, variable: name, Self.location(of: target)),
            .lower(body),
            .requireType(.bool, Self.location(of: body)),
            .exitLoop(macro, variable: name)
        ])
    }

    private mutating func enterLoop(_ macro: CELMacro, variable name: String, at location: CELSourceLocation) throws(CELError) {
        let list = try popValue()
        guard case .list(let elementType) = list.type else {
            throw CELError.unsupportedFeature(CELUnsupportedFeature.macroTarget("\(macro)", on: list.type), location)
        }
        let slot = loopSlotCount
        loopSlotCount += 1
        loopVariables[name] = CELLoopVariable(slot: slot, type: elementType)
        activeLoops.push(CELActiveLoop(list: list.ir, slot: slot))
    }

    private mutating func exitLoop(_ macro: CELMacro, variable name: String) throws(CELError) {
        let body = try popValue()
        let loop = try activeLoops.pop()
        loopVariables[name] = nil
        switch macro {
        case .exists: push(.exists(list: loop.list, slot: loop.slot, body: body.ir), .bool)
        case .all: push(.all(list: loop.list, slot: loop.slot, body: body.ir), .bool)
        }
    }

    // MARK: Constants

    private mutating func lowerListLiteral(_ items: [CELSyntax], at location: CELSourceLocation) throws(CELError) {
        guard let firstItem = items.first else {
            throw CELError.unsupportedFeature(CELUnsupportedFeature.emptyListLiteral, location)
        }
        let elementType = try constantItem(firstItem).type
        var listValues: [CELValue] = []
        for item in items {
            let constant = try constantItem(item)
            guard constant.type == elementType else {
                throw CELError.typeMismatch(expected: elementType, found: constant.type, Self.location(of: item))
            }
            listValues.append(constant.value)
        }
        pushConstant(CELConstantDeclaration(value: .list(listValues), type: .list(elementType)))
    }

    private func constantItem(_ syntax: CELSyntax) throws(CELError) -> CELConstantDeclaration {
        switch syntax {
        case .literal(let literal, _):
            return Self.constant(of: literal)
        case .unary(.negate, .literal(.int(let operand), _), let location):
            return CELConstantDeclaration(value: .int(try Self.negated(operand, at: location)), type: .int)
        case .identifier(let name, _):
            guard let constant = environment.constants[name] else { break }
            return constant
        default:
            break
        }
        throw CELError.unsupportedFeature(CELUnsupportedFeature.nonConstantListItem, Self.location(of: syntax))
    }

    private static func negated(_ operand: Int64, at location: CELSourceLocation) throws(CELError) -> Int64 {
        let (negation, overflowed) = Int64(0).subtractingReportingOverflow(operand)
        guard !overflowed else { throw CELError.integerOverflow(location) }
        return negation
    }

    private static func constant(of literal: CELLiteral) -> CELConstantDeclaration {
        switch literal {
        case .bool(let value): return CELConstantDeclaration(value: .bool(value), type: .bool)
        case .int(let value): return CELConstantDeclaration(value: .int(value), type: .int)
        case .string(let value): return CELConstantDeclaration(value: .string(value), type: .string)
        case .null: return CELConstantDeclaration(value: .null, type: .null)
        }
    }

    // MARK: Operators

    private mutating func scheduleUnary(_ unaryOperator: CELUnaryOperator, _ operand: CELSyntax, at location: CELSourceLocation) throws(CELError) {
        switch unaryOperator {
        case .not:
            schedule([.lower(operand), .requireType(.bool, Self.location(of: operand)), .buildNot])
        case .negate:
            guard case .literal(.int(let literalValue), _) = operand else {
                throw CELError.unsupportedFeature(CELUnsupportedFeature.negatedExpression, location)
            }
            pushConstant(CELConstantDeclaration(value: .int(try Self.negated(literalValue, at: location)), type: .int))
        }
    }

    private mutating func scheduleBinary(_ binaryOperator: CELBinaryOperator, _ left: CELSyntax, _ right: CELSyntax) throws(CELError) {
        switch binaryOperator {
        case .and: scheduleLogical(.and, left, right)
        case .or: scheduleLogical(.or, left, right)
        case .equal: scheduleEquality(.equal, left, right)
        case .notEqual: scheduleEquality(.notEqual, left, right)
        case .less: scheduleOrdering(.less, left, right)
        case .lessOrEqual: scheduleOrdering(.lessOrEqual, left, right)
        case .greater: scheduleOrdering(.greater, left, right)
        case .greaterOrEqual: scheduleOrdering(.greaterOrEqual, left, right)
        case .in: scheduleMembership(left, right)
        }
    }

    private mutating func scheduleLogical(_ logicalOperator: CELLogicalOperator, _ left: CELSyntax, _ right: CELSyntax) {
        schedule([
            .lower(left),
            .requireType(.bool, Self.location(of: left)),
            .lower(right),
            .requireType(.bool, Self.location(of: right)),
            .buildLogical(logicalOperator)
        ])
    }

    private mutating func buildLogical(_ logicalOperator: CELLogicalOperator) throws(CELError) {
        let right = try popValue()
        let left = try popValue()
        switch logicalOperator {
        case .and: push(.and(left.ir, right.ir), .bool)
        case .or: push(.or(left.ir, right.ir), .bool)
        }
    }

    private mutating func scheduleEquality(_ comparison: CELComparison, _ left: CELSyntax, _ right: CELSyntax) {
        if Self.isNullLiteral(right) {
            scheduleNullCheck(comparison, left)
            return
        }
        if Self.isNullLiteral(left) {
            scheduleNullCheck(comparison, right)
            return
        }
        schedule([
            .lower(left),
            .requireEquality(Self.location(of: left)),
            .lower(right),
            .requireOperandType(Self.location(of: right)),
            .buildComparison(comparison)
        ])
    }

    private mutating func scheduleOrdering(_ comparison: CELComparison, _ left: CELSyntax, _ right: CELSyntax) {
        schedule([
            .lower(left),
            .requireOrdering(Self.location(of: left)),
            .lower(right),
            .requireOperandType(Self.location(of: right)),
            .buildComparison(comparison)
        ])
    }

    private mutating func buildComparison(_ comparison: CELComparison) throws(CELError) {
        let right = try popValue()
        let left = try popValue()
        push(.compare(comparison, left.ir, right.ir), .bool)
    }

    private mutating func scheduleNullCheck(_ comparison: CELComparison, _ operand: CELSyntax) {
        let operandKind: CELNullCheckOperand = nullableVariable(named: operand) == nil ? .expression : .declaredNullableVariable
        schedule([.lower(operand), .buildNullCheck(comparison, operandKind, Self.location(of: operand))])
    }

    private mutating func buildNullCheck(_ comparison: CELComparison, _ operandKind: CELNullCheckOperand, at location: CELSourceLocation) throws(CELError) {
        let operand = try popValue()
        guard operandKind == .declaredNullableVariable || Self.isNullable(operand.type) else {
            throw CELError.typeMismatch(expected: .nullable(operand.type), found: operand.type, location)
        }
        let nullCheck = CELIR.isNull(operand.ir)
        push(comparison == .notEqual ? .not(nullCheck) : nullCheck, .bool)
    }

    private static func isNullable(_ type: CELType) -> Bool {
        switch type {
        case .nullable, .null: return true
        default: return false
        }
    }

    private mutating func scheduleMembership(_ left: CELSyntax, _ right: CELSyntax) {
        if case .list(let items, _) = right, case .allStringLiterals(let strings) = Self.classify(items) {
            schedule([.lower(left), .requireType(.string, Self.location(of: left)), .buildStringSetMembership(Set(strings))])
            return
        }
        schedule([
            .lower(left),
            .requireEquality(Self.location(of: left)),
            .lower(right),
            .requireListOfOperandType(Self.location(of: right)),
            .buildListMembership
        ])
    }

    private mutating func buildStringSetMembership(_ strings: Set<String>) throws(CELError) {
        constants.stringSets.append(strings)
        push(.inStringSet(try popValue().ir, setIndex: constants.stringSets.count - 1), .bool)
    }

    private mutating func buildListMembership() throws(CELError) {
        let list = try popValue()
        let operand = try popValue()
        push(.inList(operand.ir, list.ir), .bool)
    }

    private static func classify(_ items: [CELSyntax]) -> CELListLiteralItems {
        var strings: [String] = []
        for item in items {
            guard case .literal(.string(let text), _) = item else { return .mixed }
            strings.append(text)
        }
        return .allStringLiterals(strings)
    }

    private static func isNullLiteral(_ syntax: CELSyntax) -> Bool {
        guard case .literal(.null, _) = syntax else { return false }
        return true
    }

    // MARK: Conditional

    private mutating func scheduleConditional(_ condition: CELSyntax, _ whenTrue: CELSyntax, _ whenFalse: CELSyntax) {
        let narrowing = narrowing(by: condition)
        schedule(
            [.lower(condition), .requireType(.bool, Self.location(of: condition))]
            + branchSteps(whenTrue, narrowing: narrowing, branch: .whenTrue)
            + branchSteps(whenFalse, narrowing: narrowing, branch: .whenFalse)
            + [.buildConditional(Self.location(of: whenFalse))]
        )
    }

    private func branchSteps(_ syntax: CELSyntax, narrowing: CELNarrowing?, branch: CELNarrowedBranch) -> [CELCheckStep] {
        guard let narrowing, narrowing.branch == branch, !narrowedVariables.contains(narrowing.variable) else {
            return [.lower(syntax)]
        }
        return [.enterNarrowing(narrowing.variable), .lower(syntax), .exitNarrowing(narrowing.variable)]
    }

    private mutating func buildConditional(at location: CELSourceLocation) throws(CELError) {
        let whenFalse = try popValue()
        let whenTrue = try popValue()
        let condition = try popValue()
        guard whenFalse.type == whenTrue.type else {
            throw CELError.typeMismatch(expected: whenTrue.type, found: whenFalse.type, location)
        }
        push(.conditional(condition.ir, whenTrue.ir, whenFalse.ir), whenTrue.type)
    }

    private func narrowing(by condition: CELSyntax) -> CELNarrowing? {
        guard case .binary(let binaryOperator, let left, let right, _) = condition else { return nil }
        let branch: CELNarrowedBranch
        switch binaryOperator {
        case .equal: branch = .whenFalse
        case .notEqual: branch = .whenTrue
        default: return nil
        }
        let operand = Self.isNullLiteral(right) ? left : right
        guard Self.isNullLiteral(left) || Self.isNullLiteral(right), let variable = nullableVariable(named: operand) else {
            return nil
        }
        return CELNarrowing(variable: variable, branch: branch)
    }

    private func nullableVariable(named syntax: CELSyntax) -> CELVariable? {
        guard case .identifier(let name, _) = syntax,
              loopVariables[name] == nil,
              let declaration = environment.variables[name],
              case .nullable = declaration.type else {
            return nil
        }
        return declaration.variable
    }

    // MARK: Locations

    private static func location(of syntax: CELSyntax) -> CELSourceLocation {
        switch syntax {
        case .literal(_, let location),
             .identifier(_, let location),
             .select(_, _, let location),
             .call(_, _, _, let location),
             .list(_, let location),
             .unary(_, _, let location),
             .binary(_, _, _, let location),
             .conditional(_, _, _, let location):
            return location
        }
    }
}
