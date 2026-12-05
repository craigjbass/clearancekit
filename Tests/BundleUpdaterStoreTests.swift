//
//  BundleUpdaterStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakePolicyService

@MainActor
private final class FakePolicyService: PolicyServiceProtocol {
    private(set) var savedBundleUpdaterSignatures: [[BundleUpdaterSignature]] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies `false`.
    var failure: PolicyServiceError?

    private func requireAccepted() throws {
        guard let failure else { return }
        throw failure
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
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { try requireAccepted(); savedBundleUpdaterSignatures.append(signatures) }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { Issue.record("FakePolicyService: unexpected saveUserDisabledBaselineSigningIDs") }
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws { Issue.record("FakePolicyService: unexpected setAuditLogSensitiveFields") }
}

// MARK: - Auth helpers

private let approvedAuth: Authenticate = { _ in }

@Suite("BundleUpdaterStore")
@MainActor
struct BundleUpdaterStoreTests {
    private let existing = BundleUpdaterSignature(teamID: "TEAM1", signingID: "com.example.updater")
    private let new = BundleUpdaterSignature(teamID: "TEAM2", signingID: "com.example.other")

    @Test("add sends the full list with the new signature and leaves signatures unchanged until the push")
    func addSendsListAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = BundleUpdaterStore(service: service, authenticate: approvedAuth)
        store.receivedSignatures([existing])

        try await store.add(new)

        #expect(service.savedBundleUpdaterSignatures == [[existing, new]])
        #expect(store.signatures == [existing])

        store.receivedSignatures([existing, new])

        #expect(store.signatures == [existing, new])
    }

    @Test("remove sends the list without the signature and leaves signatures unchanged until the push")
    func removeSendsListAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = BundleUpdaterStore(service: service, authenticate: approvedAuth)
        store.receivedSignatures([existing, new])

        try await store.remove(existing)

        #expect(service.savedBundleUpdaterSignatures == [[new]])
        #expect(store.signatures == [existing, new])
    }

    @Test("add throws and leaves signatures unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = BundleUpdaterStore(service: service, authenticate: approvedAuth)
        store.receivedSignatures([existing])

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(new)
        }

        #expect(store.signatures == [existing])
        #expect(service.savedBundleUpdaterSignatures.isEmpty)
    }

    @Test("signatures wait for the first push")
    func signaturesAwaitFirstPush() {
        let store = BundleUpdaterStore(service: FakePolicyService(), authenticate: approvedAuth)

        #expect(store.signaturesPushState == .awaitingFirstPush)
    }

    @Test("an empty signatures push counts as received")
    func emptySignaturesPushIsReceived() {
        let store = BundleUpdaterStore(service: FakePolicyService(), authenticate: approvedAuth)

        store.receivedSignatures([])

        #expect(store.signaturesPushState == .received)
    }
}
