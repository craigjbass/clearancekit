//
//  AllowlistStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakePolicyService

@MainActor
private final class FakePolicyService: PolicyServiceProtocol {
    private(set) var addedEntries: [AllowlistEntry] = []
    private(set) var removedEntryIDs: [UUID] = []
    private(set) var addedAncestorEntries: [AncestorAllowlistEntry] = []
    private(set) var removedAncestorEntryIDs: [UUID] = []
    private(set) var savedUserDisabledBaselineSigningIDs: [Set<String>] = []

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
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws { try requireAccepted(); addedEntries.append(entry) }
    func removeAllowlistEntry(entryID: UUID) async throws { try requireAccepted(); removedEntryIDs.append(entryID) }
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws { try requireAccepted(); addedAncestorEntries.append(entry) }
    func removeAncestorAllowlistEntry(entryID: UUID) async throws { try requireAccepted(); removedAncestorEntryIDs.append(entryID) }
    func addQuietListEntry(_ entry: QuietListEntry) async throws { Issue.record("FakePolicyService: unexpected addQuietListEntry") }
    func removeQuietListEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeQuietListEntry") }
    func addJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected addJailRule") }
    func updateJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected updateJailRule") }
    func removeJailRule(ruleID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeJailRule") }
    func setJailEnabled(_ enabled: Bool) async throws { Issue.record("FakePolicyService: unexpected setJailEnabled") }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { Issue.record("FakePolicyService: unexpected saveBundleUpdaterSignatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { try requireAccepted(); savedUserDisabledBaselineSigningIDs.append(signingIDs) }
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws { Issue.record("FakePolicyService: unexpected setAuditLogSensitiveFields") }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let approvedAuth: Authenticate = { _ in }
private let failingAuth: Authenticate = { _ in throw AuthError() }

// MARK: - AllowlistStoreTests

@Suite("AllowlistStore")
@MainActor
struct AllowlistStoreTests {

    private func makeEntry(signingID: String = "com.example.app") -> AllowlistEntry {
        AllowlistEntry(signingID: signingID)
    }

    private func makeAncestorEntry(signingID: String = "com.example.launcher") -> AncestorAllowlistEntry {
        AncestorAllowlistEntry(signingID: signingID)
    }

    // MARK: add

    @Test("add forwards entry to service and leaves userEntries unchanged until the push")
    func addForwardsEntryAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entry = makeEntry()

        try await store.add(entry)

        #expect(store.userEntries.isEmpty)
        #expect(service.addedEntries.map(\.id) == [entry.id])

        store.receivedUserEntries([entry])

        #expect(store.userEntries.map(\.id) == [entry.id])
    }

    @Test("add throws and leaves userEntries unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let existing = makeEntry(signingID: "com.example.existing")
        store.receivedUserEntries([existing])

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(makeEntry(signingID: "com.example.new"))
        }

        #expect(store.userEntries.map(\.id) == [existing.id])
        #expect(service.addedEntries.isEmpty)
    }

    @Test("update removes then adds the entry and leaves userEntries unchanged")
    func updateForwardsRemoveThenAdd() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entry = makeEntry()
        store.receivedUserEntries([entry])
        let updated = AllowlistEntry(id: entry.id, signingID: "com.example.updated")

        try await store.update(updated)

        #expect(store.userEntries.map(\.signingID) == ["com.example.app"])
        #expect(service.removedEntryIDs == [entry.id])
        #expect(service.addedEntries.map(\.signingID) == ["com.example.updated"])
    }

    @Test("add does nothing when authentication fails")
    func addDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: failingAuth)

        do {
            try await store.add(makeEntry())
            Issue.record("Expected authentication error")
        } catch {}

        #expect(store.userEntries.isEmpty)
        #expect(service.addedEntries.isEmpty)
    }

    // MARK: remove

    @Test("remove forwards ID to service and leaves userEntries unchanged until the push")
    func removeForwardsIDAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entry = makeEntry()
        store.receivedUserEntries([entry])

        try await store.remove(entry)

        #expect(store.userEntries.map(\.id) == [entry.id])
        #expect(service.removedEntryIDs == [entry.id])
    }

    @Test("remove does nothing when authentication fails")
    func removeDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: failingAuth)
        let entry = makeEntry()
        store.receivedUserEntries([entry])

        do {
            try await store.remove(entry)
            Issue.record("Expected authentication error")
        } catch {}

        #expect(store.userEntries.count == 1)
        #expect(service.removedEntryIDs.isEmpty)
    }

    // MARK: addAncestor

    @Test("addAncestor forwards ancestor entry to service and leaves userAncestorEntries unchanged")
    func addAncestorForwards() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entry = makeAncestorEntry()

        try await store.addAncestor(entry)

        #expect(store.userAncestorEntries.isEmpty)
        #expect(service.addedAncestorEntries.map(\.id) == [entry.id])
    }

    @Test("addAncestor does nothing when authentication fails")
    func addAncestorDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: failingAuth)

        do {
            try await store.addAncestor(makeAncestorEntry())
            Issue.record("Expected authentication error")
        } catch {}

        #expect(store.userAncestorEntries.isEmpty)
        #expect(service.addedAncestorEntries.isEmpty)
    }

    // MARK: removeAncestor

    @Test("removeAncestor forwards ID to service and leaves userAncestorEntries unchanged")
    func removeAncestorForwards() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entry = makeAncestorEntry()
        store.receivedUserAncestorEntries([entry])

        try await store.removeAncestor(entry)

        #expect(store.userAncestorEntries.map(\.id) == [entry.id])
        #expect(service.removedAncestorEntryIDs == [entry.id])
    }

    // MARK: receivedManagedEntries / receivedUserEntries

    @Test("receivedManagedEntries updates managedEntries")
    func receivedManagedEntriesUpdates() {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entries = [makeEntry()]

        store.receivedManagedEntries(entries)

        #expect(store.managedEntries.map(\.id) == entries.map(\.id))
    }

    @Test("receivedUserEntries updates userEntries")
    func receivedUserEntriesUpdates() {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entries = [makeEntry()]

        store.receivedUserEntries(entries)

        #expect(store.userEntries.map(\.id) == entries.map(\.id))
    }

    @Test("receivedManagedAncestorEntries updates managedAncestorEntries")
    func receivedManagedAncestorEntriesUpdates() {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entries = [makeAncestorEntry()]

        store.receivedManagedAncestorEntries(entries)

        #expect(store.managedAncestorEntries.map(\.id) == entries.map(\.id))
    }

    @Test("receivedUserAncestorEntries updates userAncestorEntries")
    func receivedUserAncestorEntriesUpdates() {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        let entries = [makeAncestorEntry()]

        store.receivedUserAncestorEntries(entries)

        #expect(store.userAncestorEntries.map(\.id) == entries.map(\.id))
    }
}

// MARK: - Baseline entries

@Suite("AllowlistStore baseline entries")
@MainActor
struct AllowlistStoreBaselineEntryTests {
    private let finder = AllowlistEntry(signingID: "com.apple.finder", platformBinary: true)

    @Test("disabling a baseline entry sends the user disabled signing IDs with that entry")
    func disableSendsSigningIDs() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        store.receivedDisabledBaselineAllowlist(DisabledBaselineAllowlist(managedSigningIDs: [], userSigningIDs: ["com.apple.lsd"]))

        try await store.disableBaselineEntry(finder)

        #expect(service.savedUserDisabledBaselineSigningIDs == [["com.apple.lsd", "com.apple.finder"]])
        #expect(store.baselineEntryState(of: finder) == .enabled)

        store.receivedDisabledBaselineAllowlist(DisabledBaselineAllowlist(managedSigningIDs: [], userSigningIDs: ["com.apple.lsd", "com.apple.finder"]))

        #expect(store.baselineEntryState(of: finder) == .disabledByUser)
    }

    @Test("enabling a baseline entry sends the user disabled signing IDs without that entry")
    func enableSendsSigningIDsWithoutEntry() async throws {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: approvedAuth)
        store.receivedDisabledBaselineAllowlist(DisabledBaselineAllowlist(managedSigningIDs: [], userSigningIDs: ["com.apple.finder"]))

        try await store.enableBaselineEntry(finder)

        #expect(service.savedUserDisabledBaselineSigningIDs == [[]])
        #expect(store.baselineEntryState(of: finder) == .disabledByUser)
    }

    @Test("disabling a baseline entry does nothing when authentication fails")
    func disableDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = AllowlistStore(service: service, authenticate: failingAuth)

        do {
            try await store.disableBaselineEntry(finder)
            Issue.record("Expected authentication error")
        } catch {}

        #expect(service.savedUserDisabledBaselineSigningIDs.isEmpty)
        #expect(store.baselineEntryState(of: finder) == .enabled)
    }

    @Test("disabling a baseline entry throws and keeps the entry enabled when the service rejects the write")
    func disableThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = AllowlistStore(service: service, authenticate: approvedAuth)

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.disableBaselineEntry(finder)
        }

        #expect(store.baselineEntryState(of: finder) == .enabled)
    }

    @Test("a baseline entry that the managed profile disables reports disabled by profile")
    func managedDisabledReportsDisabledByProfile() {
        let store = AllowlistStore(service: FakePolicyService(), authenticate: approvedAuth)
        store.receivedDisabledBaselineAllowlist(DisabledBaselineAllowlist(managedSigningIDs: ["com.apple.finder"], userSigningIDs: ["com.apple.finder"]))

        #expect(store.baselineEntryState(of: finder) == .disabledByManagedProfile)
    }
}
