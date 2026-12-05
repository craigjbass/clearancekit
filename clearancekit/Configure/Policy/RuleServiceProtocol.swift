//
//  RuleServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter writes that `PolicyStore` sends. Each method returns when
/// opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol RuleServiceProtocol: AnyObject {
    func addRule(_ rule: FAARule) async throws
    func updateRule(_ rule: FAARule) async throws
    func removeRule(ruleID: UUID) async throws
}
