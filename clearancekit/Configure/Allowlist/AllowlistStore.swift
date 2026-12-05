//
//  AllowlistStore.swift
//  clearancekit
//

import Foundation
import Combine

/// View-layer cache of the active global allowlist.
///
/// The opfilter service is the authoritative store. This class holds a local copy
/// pushed down via XPC and forwards all mutations up to opfilter.
@MainActor
final class AllowlistStore: ObservableObject {
    static let shared = AllowlistStore(
        service: XPCClient.shared,
        authenticate: { try await BiometricAuth.authenticate(reason: $0) }
    )

    /// Baseline entries: compiled-in signing-ID rules plus XProtect executables
    /// discovered by scanning the bundle at launch. Always allowed; read-only in the GUI.
    @Published private(set) var baselineEntries: [AllowlistEntry] = baselineAllowlist + enumerateXProtectEntries()

    /// Entries delivered via MDM or a .mobileconfig profile. Read-only in the GUI.
    @Published private(set) var managedEntries: [AllowlistEntry] = []

    /// User-configurable entries managed by opfilter.
    @Published private(set) var userEntries: [AllowlistEntry] = []

    /// Ancestor allowlist entries delivered via MDM or a .mobileconfig profile. Read-only in the GUI.
    @Published private(set) var managedAncestorEntries: [AncestorAllowlistEntry] = []

    /// User-configurable ancestor allowlist entries managed by opfilter.
    @Published private(set) var userAncestorEntries: [AncestorAllowlistEntry] = []

    /// Baseline entries that the managed profile or the user removes from the allowlist.
    @Published private(set) var disabledBaseline: DisabledBaselineAllowlist = .none

    private let service: AllowlistServiceProtocol
    private let authenticate: Authenticate

    init(service: AllowlistServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    // MARK: - Service push

    func receivedManagedEntries(_ entries: [AllowlistEntry]) {
        managedEntries = entries
    }

    func receivedUserEntries(_ entries: [AllowlistEntry]) {
        userEntries = entries
    }

    func receivedManagedAncestorEntries(_ entries: [AncestorAllowlistEntry]) {
        managedAncestorEntries = entries
    }

    func receivedUserAncestorEntries(_ entries: [AncestorAllowlistEntry]) {
        userAncestorEntries = entries
    }

    func receivedDisabledBaselineAllowlist(_ disabled: DisabledBaselineAllowlist) {
        disabledBaseline = disabled
    }

    func baselineEntryState(of entry: AllowlistEntry) -> BaselineEntryState {
        disabledBaseline.state(ofSigningID: entry.signingID)
    }

    func disableBaselineEntry(_ entry: AllowlistEntry) async throws {
        try await authenticate("Remove a baseline entry from the global allowlist")
        try await service.saveUserDisabledBaselineSigningIDs(disabledBaseline.userSigningIDs.union([entry.signingID]))
    }

    func enableBaselineEntry(_ entry: AllowlistEntry) async throws {
        try await authenticate("Restore a baseline entry to the global allowlist")
        try await service.saveUserDisabledBaselineSigningIDs(disabledBaseline.userSigningIDs.subtracting([entry.signingID]))
    }

    // MARK: - Mutations (published lists change only from the opfilter push)

    func add(_ entry: AllowlistEntry) async throws {
        try await authenticate("Add a global allowlist entry")
        try await service.addAllowlistEntry(entry)
    }

    func remove(_ entry: AllowlistEntry) async throws {
        try await authenticate("Remove a global allowlist entry")
        try await service.removeAllowlistEntry(entryID: entry.id)
    }

    func update(_ entry: AllowlistEntry) async throws {
        try await authenticate("Update a global allowlist entry")
        try await service.removeAllowlistEntry(entryID: entry.id)
        try await service.addAllowlistEntry(entry)
    }

    func addAncestor(_ entry: AncestorAllowlistEntry) async throws {
        try await authenticate("Add a global ancestor allowlist entry")
        try await service.addAncestorAllowlistEntry(entry)
    }

    func removeAncestor(_ entry: AncestorAllowlistEntry) async throws {
        try await authenticate("Remove a global ancestor allowlist entry")
        try await service.removeAncestorAllowlistEntry(entryID: entry.id)
    }

    func updateAncestor(_ entry: AncestorAllowlistEntry) async throws {
        try await authenticate("Update a global ancestor allowlist entry")
        try await service.removeAncestorAllowlistEntry(entryID: entry.id)
        try await service.addAncestorAllowlistEntry(entry)
    }
}
