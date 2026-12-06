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
        appliesPath.split(separator: "/", omittingEmptySubsequences: true).count
    }

    var hasAppliesCondition: Bool {
        appliesCondition != nil
    }
}

// Both enums are plain raw-value enums with no stored state, so they are safe to
// send. The conformance lives here because FAAPolicy.swift is outside this change.
extension RuleSource: @unchecked Sendable {}
extension DoubleStarParentMatching: @unchecked Sendable {}
