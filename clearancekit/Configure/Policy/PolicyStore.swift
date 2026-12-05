//
//  PolicyStore.swift
//  clearancekit
//

import Foundation
import Combine

/// View-layer cache of the active policy.
///
/// The opfilter service (running as root) is the authoritative store. This class
/// holds a local copy pushed down via XPC and forwards all mutations up to opfilter.
/// There is no local disk I/O — opfilter owns persistence.
/// The result of `PolicyStore.update(_:)`.
enum RuleUpdateOutcome: Equatable {
    case updated
    /// The rule is no longer in the user rules, so nothing was sent to opfilter.
    case ruleNotFound
}

@MainActor
final class PolicyStore: ObservableObject {
    static let shared = PolicyStore(
        service: XPCClient.shared,
        authenticate: { try await BiometricAuth.authenticate(reason: $0) }
    )

    /// Compile-time baseline rules. These are enforced by opfilter first and
    /// cannot be modified through the GUI.
    @Published private(set) var baselineRules: [FAARule] = faaPolicy

    /// Rules delivered via MDM or a .mobileconfig profile. Read-only in the GUI;
    /// the authoritative snapshot is pushed by opfilter via `receivedManagedRules(_:)`.
    @Published private(set) var managedRules: [FAARule] = []

    /// User-configurable rules managed by opfilter. Mutations are sent over XPC;
    /// the authoritative snapshot is pushed back via `receivedUserRules(_:)`.
    @Published private(set) var userRules: [FAARule] = []
    @Published private(set) var userRulesPushState: PushedListState = .awaitingFirstPush

    func doubleStarCompatibilityRuleCount(builtInPresetRules: [FAARule]) -> Int {
        countDoubleStarCompatibilityRules(in: baselineRules + managedRules + userRules, builtInPresetRules: builtInPresetRules)
    }

    private let service: PolicyServiceProtocol
    private let authenticate: Authenticate

    init(service: PolicyServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    // MARK: - Service push

    func receivedManagedRules(_ rules: [FAARule]) {
        managedRules = rules
    }

    func receivedUserRules(_ rules: [FAARule]) {
        userRules = rules
        userRulesPushState = .received
    }

    // MARK: - Mutations (Touch ID required, then XPC; userRules changes only from the opfilter push)

    func add(_ rule: FAARule) async throws {
        try await authenticate("Add a policy rule")
        try await service.addRule(rule)
    }

    func update(_ rule: FAARule) async throws -> RuleUpdateOutcome {
        guard userRules.contains(where: { $0.id == rule.id }) else { return .ruleNotFound }
        try await authenticate("Update a policy rule")
        try await service.updateRule(rule)
        return .updated
    }

    func remove(_ rule: FAARule) async throws {
        try await authenticate("Remove a policy rule")
        try await service.removeRule(ruleID: rule.id)
    }

    func allowProcess(teamID: String, signingID: String, inRule ruleID: UUID) async throws {
        guard userRules.contains(where: { $0.id == ruleID }) else { return }
        try await authenticate("Allow this process")
        let signature = normalisedSignature(teamID: teamID, signingID: signingID)
        guard let updated = ruleAppendingSignature(signature, toRuleWithID: ruleID, keyPath: \.allowedSignatures) else { return }
        try await service.updateRule(updated)
    }

    // MARK: - Batch mutations (single Touch ID prompt for multiple rules)

    func addAll(_ rules: [FAARule], reason: String) async throws {
        let newRules = rules.filter { rule in !userRules.contains { $0.id == rule.id } }
        guard !newRules.isEmpty else { return }
        try await authenticate(reason)
        for rule in newRules {
            try await service.addRule(rule)
        }
    }

    func removeAll(_ rules: [FAARule], reason: String) async throws {
        let ids = Set(rules.map(\.id))
        guard userRules.contains(where: { ids.contains($0.id) }) else { return }
        try await authenticate(reason)
        for rule in rules {
            try await service.removeRule(ruleID: rule.id)
        }
    }

    func updateAll(_ rules: [FAARule], reason: String) async throws {
        let updates = rules.filter { rule in userRules.contains { $0.id == rule.id } }
        guard !updates.isEmpty else { return }
        try await authenticate(reason)
        for rule in updates {
            try await service.updateRule(rule)
        }
    }

    func replaceAll(_ oldRules: [FAARule], with newRules: [FAARule], reason: String) async throws {
        try await authenticate(reason)
        for rule in oldRules {
            try await service.removeRule(ruleID: rule.id)
        }
        for rule in newRules {
            try await service.addRule(rule)
        }
    }

    func allowAncestor(teamID: String, signingID: String, inRule ruleID: UUID) async throws {
        guard userRules.contains(where: { $0.id == ruleID }) else { return }
        try await authenticate("Allow this ancestor process")
        let signature = normalisedSignature(teamID: teamID, signingID: signingID)
        guard let updated = ruleAppendingSignature(signature, toRuleWithID: ruleID, keyPath: \.allowedAncestorSignatures) else { return }
        try await service.updateRule(updated)
    }

    // MARK: - Private helpers

    private func normalisedSignature(teamID: String, signingID: String) -> ProcessSignature {
        ProcessSignature(
            teamID: teamID.isEmpty ? appleTeamID : teamID,
            signingID: signingID.isEmpty ? "*" : signingID
        )
    }

    private func ruleAppendingSignature(
        _ signature: ProcessSignature,
        toRuleWithID ruleID: UUID,
        keyPath: WritableKeyPath<FAARule, [ProcessSignature]>
    ) -> FAARule? {
        guard var rule = userRules.first(where: { $0.id == ruleID }) else { return nil }
        if !rule[keyPath: keyPath].contains(signature) {
            rule[keyPath: keyPath].append(signature)
        }
        return rule
    }
}
