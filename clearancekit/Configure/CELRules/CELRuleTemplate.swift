//
//  CELRuleTemplate.swift
//  clearancekit
//

import Foundation

enum CELRuleTemplate {
    static func newRuleDefinition(id: UUID) -> CELRuleDefinition {
        CELRuleDefinition(
            id: id,
            title: "New rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Users/*/Documents/Protected",
            appliesCondition: "access == WRITE",
            evaluation: "process.signature in ['apple:com.apple.finder'] ? ALLOW : DENY",
            authorizationSessionDuration: 300,
            tests: []
        )
    }
}
