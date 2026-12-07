//
//  CELRuleServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter CEL rule writes that `CELRuleStore` sends. Each method returns
/// when opfilter confirms the write, and throws when the write did not apply.
@MainActor
protocol CELRuleServiceProtocol: AnyObject {
    func addCELRule(_ definition: CELRuleDefinition) async throws
    func updateCELRule(_ definition: CELRuleDefinition) async throws
    func removeCELRule(ruleID: UUID) async throws
}
