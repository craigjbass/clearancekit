struct CELCompiledProgram: Sendable {
    let expression: any CELCompiledExpression
    let analysis: CELAnalysis
    let responsibleRead: CELResponsibleRead
    let cost: CELCost
    let source: String
    let stringConstants: Set<String>
}

struct CELCompiler {
    static func compile(
        _ source: String,
        expecting type: CELType,
        in environment: CELEnvironment = .faaRule,
        limit: CELCostLimit = .faaRule
    ) -> Result<CELCompiledProgram, CELError> {
        let syntax: CELSyntax
        switch CELParser.parse(source) {
        case .success(let parsed): syntax = parsed
        case .failure(let error): return .failure(error)
        }
        let typed: CELTypedExpression
        switch CELTypeChecker.check(syntax, in: environment) {
        case .success(let checked): typed = checked
        case .failure(let error): return .failure(error)
        }
        guard typed.type == type else {
            return .failure(.wrongResultType(expected: type, found: typed.type))
        }
        let cost = CELCostModel.cost(of: typed)
        guard !cost.exceeds(limit) else {
            return .failure(.costLimitExceeded(cost, limit))
        }
        return .success(CELCompiledProgram(
            expression: CELTreeInterpreter(typed),
            analysis: CELAnalysis(typed),
            responsibleRead: CELResponsibleRead(typed),
            cost: cost,
            source: source,
            stringConstants: stringConstants(in: typed.constants)
        ))
    }

    private static func stringConstants(in pool: CELConstantPool) -> Set<String> {
        var constants = pool.stringSets.reduce(into: Set<String>()) { $0.formUnion($1) }
        for value in pool.values {
            switch value {
            case .string(let text):
                constants.insert(text)
            case .list(let elements):
                constants.formUnion(elements.compactMap(\.stringConstant))
            default:
                break
            }
        }
        return constants
    }
}

private extension CELValue {
    var stringConstant: String? {
        guard case .string(let text) = self else { return nil }
        return text
    }
}
