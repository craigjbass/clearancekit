//
//  PushedCELRuleList.swift
//  clearancekit
//

import Foundation

/// The rule lists in one CEL rule stream state that opfilter sent.
struct PushedCELRuleList: Equatable {
    let userRules: [CELRuleDefinition]
    let managedRules: [CELRuleDefinition]
    let compileFailures: [CELRuleCompileFailure]
    let usesDeprecatedFAAPolicyKey: Bool
    let readiness: CELRuleListReadiness
}
