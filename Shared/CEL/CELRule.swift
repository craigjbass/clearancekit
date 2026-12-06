import Foundation

struct CELRule: Sendable {
    let id: UUID
    let source: RuleSource
    let appliesPath: String
    let doubleStarParentMatching: DoubleStarParentMatching
    let appliesCondition: CELCompiledProgram?
    let evaluation: CELCompiledProgram
    let authorizationSessionDuration: TimeInterval
}

extension CELRule {
    var specificity: Int {
        pathSpecificity(appliesPath)
    }

    var hasAppliesCondition: Bool {
        appliesCondition != nil
    }
}
