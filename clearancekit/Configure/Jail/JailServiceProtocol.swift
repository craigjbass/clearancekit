//
//  JailServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter writes that `JailStore` sends. Each method returns when
/// opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol JailServiceProtocol: AnyObject {
    func addJailRule(_ rule: JailRule) async throws
    func updateJailRule(_ rule: JailRule) async throws
    func removeJailRule(ruleID: UUID) async throws
    func setJailEnabled(_ enabled: Bool) async throws
}
