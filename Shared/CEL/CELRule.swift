import Foundation

struct CELRuleIdentity: Equatable, Sendable {
    let id: UUID
    let source: RuleSource
    let appliesPath: String
    let title: String
}

struct CELRule: Sendable {
    let id: UUID
    let source: RuleSource
    let title: String
    let appliesPath: String
    let doubleStarParentMatching: DoubleStarParentMatching
    let appliesCondition: CELCompiledProgram?
    let evaluation: CELCompiledProgram
    let authorizationSessionDuration: TimeInterval
    let readsAncestors: Bool
    let readsResponsible: Bool
    let responsibleRead: CELResponsibleRead

    // The read flags are worked out once here so that the AUTH path reads two
    // stored values per applying rule and allocates nothing.
    init(
        id: UUID,
        source: RuleSource,
        title: String,
        appliesPath: String,
        doubleStarParentMatching: DoubleStarParentMatching,
        appliesCondition: CELCompiledProgram?,
        evaluation: CELCompiledProgram,
        authorizationSessionDuration: TimeInterval
    ) {
        self.id = id
        self.source = source
        self.title = title
        self.appliesPath = appliesPath
        self.doubleStarParentMatching = doubleStarParentMatching
        self.appliesCondition = appliesCondition
        self.evaluation = evaluation
        self.authorizationSessionDuration = authorizationSessionDuration
        let analyses = [appliesCondition?.analysis, evaluation.analysis].compactMap { $0 }
        self.readsAncestors = analyses.contains { $0.readsProcessAncestors || $0.readsResponsibleAncestors }
        self.readsResponsible = analyses.contains { $0.variablesRead.contains(.responsible) }
        self.responsibleRead = (appliesCondition?.responsibleRead ?? .never).combined(with: evaluation.responsibleRead)
    }
}

extension CELRule {
    var identity: CELRuleIdentity {
        CELRuleIdentity(id: id, source: source, appliesPath: appliesPath, title: title)
    }

    var specificity: Int {
        pathSpecificity(appliesPath)
    }

    var hasAppliesCondition: Bool {
        appliesCondition != nil
    }
}
