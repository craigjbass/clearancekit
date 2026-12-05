//
//  PolicyServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The subset of the XPC service interface that the configuration stores
/// use to send writes to opfilter. Each method returns when opfilter confirms
/// the write, and throws `PolicyServiceError` when the write did not apply.
@MainActor
protocol PolicyServiceProtocol: AnyObject {
    func addRule(_ rule: FAARule) async throws
    func updateRule(_ rule: FAARule) async throws
    func removeRule(ruleID: UUID) async throws
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws
    func removeAllowlistEntry(entryID: UUID) async throws
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws
    func removeAncestorAllowlistEntry(entryID: UUID) async throws
    func addQuietListEntry(_ entry: QuietListEntry) async throws
    func removeQuietListEntry(entryID: UUID) async throws
    func addJailRule(_ rule: JailRule) async throws
    func updateJailRule(_ rule: JailRule) async throws
    func removeJailRule(ruleID: UUID) async throws
    func setJailEnabled(_ enabled: Bool) async throws
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws
}

/// A function that authenticates the user before a sensitive mutation is applied.
/// The `reason` string is shown in the Touch ID / password prompt.
typealias Authenticate = @Sendable (String) async throws -> Void
