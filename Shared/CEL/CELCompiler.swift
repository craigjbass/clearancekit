struct CELCompiledProgram: Sendable {
    let expression: any CELCompiledExpression
    let analysis: CELAnalysis
    let cost: CELCost
    let source: String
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
            cost: cost,
            source: source
        ))
    }
}
