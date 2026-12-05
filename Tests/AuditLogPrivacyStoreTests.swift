//
//  AuditLogPrivacyStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakePolicyService

@MainActor
private final class FakePolicyService: PolicyServiceProtocol {
    private(set) var savedAuditLogSensitiveFields: [AuditLogSensitiveFields] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies `false`.
    var failure: PolicyServiceError?

    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws {
        if let failure { throw failure }
        savedAuditLogSensitiveFields.append(sensitiveFields)
    }

    func addRule(_ rule: FAARule) async throws { Issue.record("FakePolicyService: unexpected addRule") }
    func updateRule(_ rule: FAARule) async throws { Issue.record("FakePolicyService: unexpected updateRule") }
    func removeRule(ruleID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeRule") }
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws { Issue.record("FakePolicyService: unexpected addAllowlistEntry") }
    func removeAllowlistEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeAllowlistEntry") }
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws { Issue.record("FakePolicyService: unexpected addAncestorAllowlistEntry") }
    func removeAncestorAllowlistEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeAncestorAllowlistEntry") }
    func addQuietListEntry(_ entry: QuietListEntry) async throws { Issue.record("FakePolicyService: unexpected addQuietListEntry") }
    func removeQuietListEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeQuietListEntry") }
    func addJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected addJailRule") }
    func updateJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected updateJailRule") }
    func removeJailRule(ruleID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeJailRule") }
    func setJailEnabled(_ enabled: Bool) async throws { Issue.record("FakePolicyService: unexpected setJailEnabled") }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { Issue.record("FakePolicyService: unexpected saveBundleUpdaterSignatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { Issue.record("FakePolicyService: unexpected saveUserDisabledBaselineSigningIDs") }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let approvedAuth: Authenticate = { _ in }
private let failingAuth: Authenticate = { _ in throw AuthError() }

@Suite("AuditLogPrivacyStore")
@MainActor
struct AuditLogPrivacyStoreTests {
    private let redacted = AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .redacted)
    private let visible = AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .visible)

    @Test("the setting is unknown until the first push")
    func settingUnknownUntilPush() {
        let store = AuditLogPrivacyStore(service: FakePolicyService(), authenticate: approvedAuth)

        #expect(store.setting == nil)

        store.receivedSetting(redacted)

        #expect(store.setting == redacted)
    }

    @Test("a change sends the value and leaves the setting unchanged until the push")
    func changeSendsValueAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = AuditLogPrivacyStore(service: service, authenticate: approvedAuth)
        store.receivedSetting(redacted)

        try await store.setUserSensitiveFields(.visible)

        #expect(service.savedAuditLogSensitiveFields == [.visible])
        #expect(store.setting == redacted)

        store.receivedSetting(visible)

        #expect(store.setting == visible)
    }

    @Test("a failed authentication sends nothing")
    func failedAuthenticationSendsNothing() async {
        let service = FakePolicyService()
        let store = AuditLogPrivacyStore(service: service, authenticate: failingAuth)
        store.receivedSetting(redacted)

        await #expect(throws: AuthError.self) {
            try await store.setUserSensitiveFields(.visible)
        }

        #expect(service.savedAuditLogSensitiveFields.isEmpty)
    }

    @Test("a rejected write throws and leaves the setting unchanged")
    func rejectedWriteThrows() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = AuditLogPrivacyStore(service: service, authenticate: approvedAuth)
        store.receivedSetting(redacted)

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.setUserSensitiveFields(.visible)
        }

        #expect(store.setting == redacted)
    }
}
