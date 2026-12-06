//
//  CELShadowDecisionKind.swift
//

public enum CELShadowDecisionKind: String, Sendable, Equatable {
    case allowed
    case denied
    case requiresAuthorization
    case noRuleApplies
    case error
}

public enum CELShadowCompileStage: String, Sendable, Equatable {
    case translation
    case typeCheck
    case costLimit
}
