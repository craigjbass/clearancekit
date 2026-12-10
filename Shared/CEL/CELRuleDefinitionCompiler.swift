import Foundation

enum CELRuleCompileError: Error, Equatable, Sendable {
    case invalidPath(PathPatternError)
    case appliesCondition(CELError)
    case appliesConditionIssue(CELAppliesConditionIssue)
    case evaluation(CELError)
}

enum CELCompileFailureEnforcement: String, Codable, Sendable {
    case deniesAllAccess
    case notEnforced
}

struct CELRuleCompileFailure: Codable, Equatable, Sendable {
    let ruleID: UUID
    let source: RuleSource
    let title: String
    let appliesPath: String
    let errorText: String
    let enforcement: CELCompileFailureEnforcement
}

extension CELRuleCompileError {
    // A rule without a valid path has no path to deny, so opfilter cannot fail closed on it.
    var enforcement: CELCompileFailureEnforcement {
        switch self {
        case .invalidPath: return .notEnforced
        case .appliesCondition, .appliesConditionIssue, .evaluation: return .deniesAllAccess
        }
    }
}

enum CELRuleDefinitionCompiler {
    static func compile(_ definition: CELRuleDefinition, source: RuleSource) -> Result<CELRule, CELRuleCompileError> {
        validatePath(definition.appliesPath)
            .flatMap { compileAppliesCondition(of: definition) }
            .flatMap { appliesCondition in
                compileEvaluation(definition.evaluation).map { evaluation in
                    CELRule(
                        id: definition.id,
                        source: source,
                        title: definition.title,
                        appliesPath: definition.appliesPath,
                        doubleStarParentMatching: definition.doubleStarParentMatching,
                        appliesCondition: appliesCondition,
                        evaluation: evaluation,
                        authorizationSessionDuration: definition.authorizationSessionDuration
                    )
                }
            }
    }

    static func compileFailure(of definition: CELRuleDefinition, source: RuleSource, error: CELRuleCompileError) -> CELRuleCompileFailure {
        CELRuleCompileFailure(
            ruleID: definition.id,
            source: source,
            title: definition.title,
            appliesPath: definition.appliesPath,
            errorText: String(describing: error),
            enforcement: error.enforcement
        )
    }

    private static func validatePath(_ path: String) -> Result<Void, CELRuleCompileError> {
        switch PathPatternValidator.validity(of: path) {
        case .valid: return .success(())
        case .invalid(let error): return .failure(.invalidPath(error))
        }
    }

    private static func compileAppliesCondition(of definition: CELRuleDefinition) -> Result<CELCompiledProgram?, CELRuleCompileError> {
        if let issue = definition.appliesConditionIssue { return .failure(.appliesConditionIssue(issue)) }
        guard let source = definition.appliesCondition else { return .success(nil) }
        return CELCompiler.compile(source, expecting: .bool)
            .map { $0 }
            .mapError { .appliesCondition($0) }
    }

    private static func compileEvaluation(_ source: String) -> Result<CELCompiledProgram, CELRuleCompileError> {
        CELCompiler.compile(source, expecting: .decision).mapError { .evaluation($0) }
    }
}
