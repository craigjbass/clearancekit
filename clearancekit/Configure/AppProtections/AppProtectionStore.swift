//
//  AppProtectionStore.swift
//  clearancekit
//

import Foundation
import Combine
import os

nonisolated(unsafe) private let logger = Logger(subsystem: "uk.craigbass.clearancekit", category: "app-protection-store")

@MainActor
final class AppProtectionStore: ObservableObject {
    /// User-created app protections persisted in UserDefaults.
    @Published private(set) var protections: [AppProtection] = []

    /// App protections delivered via MDM. Read-only — cannot be edited or deleted.
    @Published private(set) var managedProtections: [AppProtection] = []

    @Published private(set) var activeDiscovery: DiscoverySession? {
        didSet { forwardDiscoveryChanges() }
    }

    private let policyStore: PolicyStore
    private let xpcClient: XPCClient
    private let storageKey = "AppProtections"
    private var discoveryCancellable: AnyCancellable?

    init(policyStore: PolicyStore, xpcClient: XPCClient) {
        self.policyStore = policyStore
        self.xpcClient = xpcClient
        load()
        managedProtections = ManagedAppProtectionLoader.load()
    }

    private func forwardDiscoveryChanges() {
        discoveryCancellable = activeDiscovery?.objectWillChange
            .sink { [weak self] _ in self?.objectWillChange.send() }
    }

    func add(from appURL: URL) async throws {
        guard let info = AppBundleIntrospector.inspect(appURL: appURL) else {
            throw AppProtectionError.inspectionFailed
        }

        guard !protections.contains(where: { $0.bundleID == info.bundleID }) else {
            throw AppProtectionError.alreadyExists
        }

        let rules = AppBundleIntrospector.generateRules(from: info)
        guard !rules.isEmpty else {
            activeDiscovery = DiscoverySession(appInfo: info, xpcClient: xpcClient)
            return
        }

        let protection = AppProtection(
            id: UUID(),
            appName: info.appName,
            appBundlePath: info.appPath,
            bundleID: info.bundleID,
            ruleIDs: rules.map(\.id),
            isEnabled: true,
            snapshotRules: rules
        )

        try await policyStore.addAll(rules, reason: "Protect \(info.appName)")
        protections.append(protection)
        save()
    }

    func create(from draft: ProtectionDraft) async throws {
        let rules = draft.toRules()
        let info = draft.appInfo
        let protection = AppProtection(
            id: UUID(),
            appName: info.appName,
            appBundlePath: info.appPath,
            bundleID: info.bundleID,
            ruleIDs: rules.map(\.id),
            isEnabled: !rules.isEmpty,
            snapshotRules: rules.isEmpty ? nil : rules
        )
        if !rules.isEmpty {
            try await policyStore.addAll(rules, reason: "Protect \(info.appName)")
        }
        protections.append(protection)
        save()
    }

    func finalizeDiscovery(_ draft: ProtectionDraft, for session: DiscoverySession) async throws {
        let rules = draft.toRules()
        precondition(!rules.isEmpty, "finalizeDiscovery called with empty draft — button should be disabled")

        let protection = AppProtection(
            id: UUID(),
            appName: session.appInfo.appName,
            appBundlePath: session.appInfo.appPath,
            bundleID: session.appInfo.bundleID,
            ruleIDs: rules.map(\.id),
            isEnabled: true,
            snapshotRules: rules
        )

        try await policyStore.addAll(rules, reason: "Protect \(session.appInfo.appName)")
        protections.append(protection)
        save()
        session.complete()
        activeDiscovery = nil
    }

    func update(_ protection: AppProtection, from draft: ProtectionDraft) async throws {
        guard let index = protections.firstIndex(where: { $0.id == protection.id }) else { return }

        let newRules = draft.toRules()

        if protections[index].isEnabled {
            let oldRules = protections[index].ruleIDs.compactMap { ruleID in
                policyStore.userRules.first { $0.id == ruleID }
            }
            try await policyStore.replaceAll(oldRules, with: newRules, reason: "Update \(protection.appName) protection")
        } else {
            try await BiometricAuth.authenticate(reason: "Update \(protection.appName) protection")
        }

        protections[index].ruleIDs = newRules.map(\.id)
        protections[index].snapshotRules = newRules
        save()
    }

    func cancelDiscovery() {
        activeDiscovery?.complete()
        activeDiscovery = nil
    }

    func enable(_ protection: AppProtection) async throws {
        guard let index = protections.firstIndex(where: { $0.id == protection.id }) else { return }
        guard let snapshot = protections[index].snapshotRules else { return }

        try await policyStore.addAll(snapshot, reason: "Enable \(protection.appName) protection")
        protections[index].isEnabled = true
        save()
    }

    func disable(_ protection: AppProtection) async throws {
        guard xpcClient.isConnected else { throw AppProtectionError.notConnected }
        guard let index = protections.firstIndex(where: { $0.id == protection.id }) else { return }

        // Snapshot current rules to preserve any modifications (e.g. signing IDs added from events)
        let currentRules = protections[index].ruleIDs.compactMap { ruleID in
            policyStore.userRules.first { $0.id == ruleID }
        }
        guard currentRules.count == protections[index].ruleIDs.count else {
            throw AppProtectionError.notConnected
        }
        protections[index].snapshotRules = currentRules

        try await policyStore.removeAll(currentRules, reason: "Disable \(protection.appName) protection")
        protections[index].isEnabled = false
        save()
    }

    func remove(_ protection: AppProtection) async throws {
        guard xpcClient.isConnected else { throw AppProtectionError.notConnected }
        guard let index = protections.firstIndex(where: { $0.id == protection.id }) else { return }

        if protections[index].isEnabled {
            let currentRules = protections[index].ruleIDs.compactMap { ruleID in
                policyStore.userRules.first { $0.id == ruleID }
            }
            guard currentRules.count == protections[index].ruleIDs.count else {
                throw AppProtectionError.notConnected
            }
            try await policyStore.removeAll(currentRules, reason: "Remove \(protection.appName) protection")
        }

        protections.remove(at: index)
        save()
    }

    private func save() {
        do {
            let data = try JSONEncoder().encode(protections)
            UserDefaults.standard.set(data, forKey: storageKey)
        } catch {
            logger.error("AppProtectionStore: Failed to encode protections for persistence: \(error)")
        }
    }

    private func load() {
        guard let data = UserDefaults.standard.data(forKey: storageKey) else { return }
        guard let loaded = try? JSONDecoder().decode([AppProtection].self, from: data) else {
            logger.error("AppProtectionStore: Failed to decode stored protections — clearing (schema change)")
            UserDefaults.standard.removeObject(forKey: storageKey)
            return
        }
        protections = loaded
    }
}
