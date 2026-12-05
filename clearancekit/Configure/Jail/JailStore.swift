//
//  JailStore.swift
//  clearancekit
//

import Foundation
import Combine

@MainActor
final class JailStore: ObservableObject {
    static let shared = JailStore(
        service: XPCClient.shared,
        authenticate: { try await BiometricAuth.authenticate(reason: $0) }
    )

    @Published private(set) var managedRules: [JailRule] = []
    @Published private(set) var userRules: [JailRule] = []
    @Published private(set) var userRulesPushState: PushedListState = .awaitingFirstPush
    @Published private(set) var isEnabled: Bool = false

    private let service: PolicyServiceProtocol
    private let authenticate: Authenticate

    init(service: PolicyServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    // MARK: - Service push

    func receivedManagedRules(_ rules: [JailRule]) {
        managedRules = rules
    }

    func receivedUserRules(_ rules: [JailRule]) {
        userRules = rules
        userRulesPushState = .received
    }

    func receivedJailEnabled(_ enabled: Bool) {
        isEnabled = enabled
    }

    // MARK: - Jail toggle (isEnabled changes only from the opfilter push)

    func setEnabled(_ enabled: Bool) async throws {
        try await service.setJailEnabled(enabled)
    }

    // MARK: - Mutations (userRules changes only from the opfilter push)

    func add(_ rule: JailRule) async throws {
        try await authenticate("Add a jail rule")
        try await service.addJailRule(rule)
    }

    func update(_ rule: JailRule) async throws {
        try await authenticate("Update a jail rule")
        try await service.updateJailRule(rule)
    }

    func remove(_ rule: JailRule) async throws {
        try await authenticate("Remove a jail rule")
        try await service.removeJailRule(ruleID: rule.id)
    }

    @discardableResult
    func importRules(_ rules: [JailRule]) async throws -> Int {
        guard !rules.isEmpty else { return 0 }
        try await authenticate("Import \(rules.count) jail rule(s)")
        let existingIDs = Set(userRules.map(\.id))
        var importedCount = 0
        for rule in rules where !existingIDs.contains(rule.id) {
            let imported = JailRule(
                id: rule.id,
                name: rule.name,
                source: .user,
                jailedSignature: rule.jailedSignature,
                allowedPathPrefixes: rule.allowedPathPrefixes
            )
            try await service.addJailRule(imported)
            importedCount += 1
        }
        return importedCount
    }

    func allowPath(_ path: String, inRule ruleID: UUID) async throws {
        guard userRules.contains(where: { $0.id == ruleID }) else { return }
        try await authenticate("Allow this path in jail rule")
        guard var rule = userRules.first(where: { $0.id == ruleID }) else { return }
        guard !rule.allowedPathPrefixes.contains(path) else { return }
        rule.allowedPathPrefixes.append(path)
        try await service.updateJailRule(rule)
    }
}
