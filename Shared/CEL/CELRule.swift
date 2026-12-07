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
