//
//  QuietListStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakePolicyService

@MainActor
private final class FakePolicyService: PolicyServiceProtocol {
    private(set) var addedQuietListEntries: [QuietListEntry] = []
    private(set) var removedQuietListEntryIDs: [UUID] = []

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
    func addQuietListEntry(_ entry: QuietListEntry) async throws { try requireAccepted(); addedQuietListEntries.append(entry) }
    func removeQuietListEntry(entryID: UUID) async throws { try requireAccepted(); removedQuietListEntryIDs.append(entryID) }
    func addJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected addJailRule") }
    func updateJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected updateJailRule") }
    func removeJailRule(ruleID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeJailRule") }
    func setJailEnabled(_ enabled: Bool) async throws { Issue.record("FakePolicyService: unexpected setJailEnabled") }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { Issue.record("FakePolicyService: unexpected saveBundleUpdaterSignatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { Issue.record("FakePolicyService: unexpected saveUserDisabledBaselineSigningIDs") }
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws { Issue.record("FakePolicyService: unexpected setAuditLogSensitiveFields") }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let approvedAuth: Authenticate = { _ in }
private let failingAuth: Authenticate = { _ in throw AuthError() }

@Suite("QuietListStore")
@MainActor
struct QuietListStoreTests {

    private func makeEntry(signingID: String = "com.example.noisy") -> QuietListEntry {
        QuietListEntry(id: UUID(), signingID: signingID, processPath: "", platformBinary: false, teamID: "TEAM123")
    }

    @Test("baselineEntries is the compiled-in baseline quiet list")
    func baselineEntriesIsBaseline() {
        let store = QuietListStore(service: FakePolicyService(), authenticate: approvedAuth)

        #expect(store.baselineEntries == baselineQuietList)
    }

    @Test("add forwards entry to service and leaves userEntries unchanged until the push")
    func addForwardsAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = QuietListStore(service: service, authenticate: approvedAuth)
        let entry = makeEntry()

        try await store.add(entry)

        #expect(store.userEntries.isEmpty)
        #expect(service.addedQuietListEntries == [entry])

        store.receivedUserEntries([entry])

        #expect(store.userEntries == [entry])
    }

    @Test("add throws and leaves userEntries unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = QuietListStore(service: service, authenticate: approvedAuth)
        let existing = makeEntry(signingID: "com.example.existing")
        store.receivedUserEntries([existing])

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(makeEntry(signingID: "com.example.new"))
        }

        #expect(store.userEntries == [existing])
        #expect(service.addedQuietListEntries.isEmpty)
    }

    @Test("add does nothing when authentication fails")
    func addDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = QuietListStore(service: service, authenticate: failingAuth)

        do {
            try await store.add(makeEntry())
            Issue.record("Expected authentication error")
        } catch is AuthError {}
        catch {
            Issue.record("Unexpected error \(error)")
        }

        #expect(store.userEntries.isEmpty)
        #expect(service.addedQuietListEntries.isEmpty)
    }

    @Test("remove forwards ID to service and leaves userEntries unchanged until the push")
    func removeForwardsAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = QuietListStore(service: service, authenticate: approvedAuth)
        let entry = makeEntry()
        store.receivedUserEntries([entry])

        try await store.remove(entry)

        #expect(store.userEntries == [entry])
        #expect(service.removedQuietListEntryIDs == [entry.id])
    }

    @Test("remove does nothing when authentication fails")
    func removeDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = QuietListStore(service: service, authenticate: failingAuth)
        let entry = makeEntry()
        store.receivedUserEntries([entry])

        do {
            try await store.remove(entry)
            Issue.record("Expected authentication error")
        } catch is AuthError {}
        catch {
            Issue.record("Unexpected error \(error)")
        }

        #expect(store.userEntries == [entry])
        #expect(service.removedQuietListEntryIDs.isEmpty)
    }

    @Test("receivedManagedEntries replaces managedEntries")
    func receivedManagedEntriesReplaces() {
        let store = QuietListStore(service: FakePolicyService(), authenticate: approvedAuth)
        let entries = [makeEntry(signingID: "managed.noisy")]

        store.receivedManagedEntries(entries)

        #expect(store.managedEntries == entries)
    }

    @Test("receivedUserEntries replaces userEntries")
    func receivedUserEntriesReplaces() {
        let store = QuietListStore(service: FakePolicyService(), authenticate: approvedAuth)
        let entries = [makeEntry(signingID: "user.noisy")]

        store.receivedUserEntries(entries)

        #expect(store.userEntries == entries)
    }
}
