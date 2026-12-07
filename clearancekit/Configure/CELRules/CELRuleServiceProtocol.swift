//
//  CELRuleServiceProtocol.swift
//  clearancekit
//

import Foundation

@MainActor
protocol CELRuleServiceProtocol: AnyObject {
    func addCELRule(_ definition: CELRuleDefinition) async throws
    func updateCELRule(_ definition: CELRuleDefinition) async throws
    func removeCELRule(ruleID: UUID) async throws
    func setCELEngineDecides(_ enabled: Bool) async throws
}
