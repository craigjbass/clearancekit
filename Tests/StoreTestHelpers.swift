//
//  StoreTestHelpers.swift
//  clearancekitTests
//

import Foundation

// MARK: - FakePolicyService

@MainActor
final class FakePolicyService: PolicyServiceProtocol {
    private(set) var addedRules: [FAARule] = []
    private(set) var updatedRules: [FAARule] = []
    private(set) var removedRuleIDs: [UUID] = []
    private(set) var addedEntries: [AllowlistEntry] = []
    private(set) var removedEntryIDs: [UUID] = []
    private(set) var addedAncestorEntries: [AncestorAllowlistEntry] = []
    private(set) var removedAncestorEntryIDs: [UUID] = []
    private(set) var addedJailRules: [JailRule] = []
    private(set) var updatedJailRules: [JailRule] = []
    private(set) var removedJailRuleIDs: [UUID] = []
    private(set) var jailEnabledCalls: [Bool] = []
    private(set) var addedQuietListEntries: [QuietListEntry] = []
    private(set) var removedQuietListEntryIDs: [UUID] = []
    private(set) var savedUserDisabledBaselineSigningIDs: [Set<String>] = []
    private(set) var savedBundleUpdaterSignatures: [[BundleUpdaterSignature]] = []
    private(set) var savedAuditLogSensitiveFields: [AuditLogSensitiveFields] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies `false`.
    var failure: PolicyServiceError? = nil

    private func requireAccepted() throws {
        guard let failure else { return }
        throw failure
    }

    func addRule(_ rule: FAARule) async throws { try requireAccepted(); addedRules.append(rule) }
    func updateRule(_ rule: FAARule) async throws { try requireAccepted(); updatedRules.append(rule) }
    func removeRule(ruleID: UUID) async throws { try requireAccepted(); removedRuleIDs.append(ruleID) }
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws { try requireAccepted(); addedEntries.append(entry) }
    func removeAllowlistEntry(entryID: UUID) async throws { try requireAccepted(); removedEntryIDs.append(entryID) }
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws { try requireAccepted(); addedAncestorEntries.append(entry) }
    func removeAncestorAllowlistEntry(entryID: UUID) async throws { try requireAccepted(); removedAncestorEntryIDs.append(entryID) }
    func addJailRule(_ rule: JailRule) async throws { try requireAccepted(); addedJailRules.append(rule) }
    func updateJailRule(_ rule: JailRule) async throws { try requireAccepted(); updatedJailRules.append(rule) }
    func removeJailRule(ruleID: UUID) async throws { try requireAccepted(); removedJailRuleIDs.append(ruleID) }
    func setJailEnabled(_ enabled: Bool) async throws { try requireAccepted(); jailEnabledCalls.append(enabled) }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { try requireAccepted(); savedBundleUpdaterSignatures.append(signatures) }
    func addQuietListEntry(_ entry: QuietListEntry) async throws { try requireAccepted(); addedQuietListEntries.append(entry) }
    func removeQuietListEntry(entryID: UUID) async throws { try requireAccepted(); removedQuietListEntryIDs.append(entryID) }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { try requireAccepted(); savedUserDisabledBaselineSigningIDs.append(signingIDs) }
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws { try requireAccepted(); savedAuditLogSensitiveFields.append(sensitiveFields) }
}

// MARK: - Auth helpers

struct AuthError: Error {}

let approvedAuth: Authenticate = { _ in }
let failingAuth: Authenticate = { _ in throw AuthError() }
