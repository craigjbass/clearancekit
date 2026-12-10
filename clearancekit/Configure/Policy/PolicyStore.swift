//
//  PolicyStore.swift
//  clearancekit
//

import Foundation
import Combine

/// The result of `PolicyStore.update(_:)`.
enum RuleUpdateOutcome: Equatable {
    case updated
    /// The rule is no longer in the user rules, so nothing was sent to opfilter.
    case ruleNotFound
}

/// The process that an allow from an event names. A WebKit service that acts
/// for an app is checked through its responsible process, so the allow goes
/// into the responsible branch of the rule.
enum AllowedProcessRole: Equatable {
    case checkedProcess
    case responsibleProcess
}

/// The result of `PolicyStore.allowProcess` and `PolicyStore.allowAncestor`.
enum RuleAllowOutcome: Equatable {
    case allowed
    /// The rule is no longer in the user rules, so nothing was sent to opfilter.
    case ruleNotFound
    /// The rule shape has no place for the clause. Nothing was sent: the
    /// user changes the rule in the CEL rule editor.
    case needsRuleEditor
}

/// The app copy of the CEL rules. opfilter owns the rules: this store holds
/// the lists from the CEL rule stream and sends every change to opfilter.
/// A list changes only when opfilter pushes the next state.
@MainActor
final class PolicyStore: ObservableObject {
    private enum Reason {
        static let add = "Add a policy rule"
        static let update = "Update a policy rule"
        static let remove = "Remove a policy rule"
        static let allowProcess = "Allow this process"
        static let allowAncestor = "Allow this ancestor process"
    }

    let builtinRules: [CELRuleDefinition] = builtinCELRules
    @Published private(set) var userRules: [CELRuleDefinition] = []
    @Published private(set) var managedRules: [CELRuleDefinition] = []
    @Published private(set) var compileFailures: [CELRuleCompileFailure] = []
    @Published private(set) var usesDeprecatedFAAPolicyKey = false

    private let service: CELRuleServiceProtocol
    private let authenticate: Authenticate

    init(service: CELRuleServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    func doubleStarCompatibilityRuleCount(builtInPresetRules: [CELRuleDefinition]) -> Int {
        countDoubleStarCompatibilityRules(in: builtinRules + managedRules + userRules, builtInPresetRules: builtInPresetRules)
    }

    // MARK: - Service push

    func receivedRuleList(_ list: PushedCELRuleList) {
        userRules = list.userRules
        managedRules = list.managedRules
        compileFailures = list.compileFailures
        usesDeprecatedFAAPolicyKey = list.usesDeprecatedFAAPolicyKey
    }

    // MARK: - Mutations (Touch ID, then XPC; the lists change only from the opfilter push)

    func add(_ rule: CELRuleDefinition) async throws {
        try await authenticate(Reason.add)
        try await service.addCELRule(rule)
    }

    func update(_ rule: CELRuleDefinition) async throws -> RuleUpdateOutcome {
        guard isUserRule(rule.id) else { return .ruleNotFound }
        try await authenticate(Reason.update)
        try await service.updateCELRule(rule)
        return .updated
    }

    func remove(_ rule: CELRuleDefinition) async throws {
        try await authenticate(Reason.remove)
        try await service.removeCELRule(ruleID: rule.id)
    }

    func allowProcess(role: AllowedProcessRole, teamID: String, signingID: String, inRule ruleID: UUID) async throws -> RuleAllowOutcome {
        let signature = normalisedSignature(teamID: teamID, signingID: signingID)
        return try await allow(inRule: ruleID, reason: Reason.allowProcess) { evaluation in
            switch role {
            case .checkedProcess:
                return .edited(CELAllowClause.allowingProcess(signature: signature, in: evaluation))
            case .responsibleProcess:
                return CELAllowClause.allowingResponsibleProcess(signature: signature, in: evaluation)
            }
        }
    }

    func allowAncestor(role: AllowedProcessRole, teamID: String, signingID: String, inRule ruleID: UUID) async throws -> RuleAllowOutcome {
        let signature = normalisedSignature(teamID: teamID, signingID: signingID)
        return try await allow(inRule: ruleID, reason: Reason.allowAncestor) { evaluation in
            switch role {
            case .checkedProcess:
                return .edited(CELAllowClause.allowingAncestor(signature: signature, in: evaluation))
            case .responsibleProcess:
                return CELAllowClause.allowingResponsibleAncestor(signature: signature, in: evaluation)
            }
        }
    }

    private func allow(inRule ruleID: UUID, reason: String, editing edit: (String) -> CELAllowClauseEdit) async throws -> RuleAllowOutcome {
        guard let rule = userRule(withID: ruleID) else { return .ruleNotFound }
        guard case .edited(let evaluation) = edit(rule.evaluation) else { return .needsRuleEditor }
        try await authenticate(reason)
        try await service.updateCELRule(rule.replacingEvaluation(evaluation))
        return .allowed
    }

    // MARK: - Batch mutations (one Touch ID prompt for several rules)

    func addAll(_ rules: [CELRuleDefinition], reason: String) async throws {
        let newRules = rules.filter { !isUserRule($0.id) }
        guard !newRules.isEmpty else { return }
        try await authenticate(reason)
        for rule in newRules {
            try await service.addCELRule(rule)
        }
    }

    func removeAll(ruleIDs: [UUID], reason: String) async throws {
        let presentIDs = ruleIDs.filter(isUserRule)
        guard !presentIDs.isEmpty else { return }
        try await authenticate(reason)
        for ruleID in presentIDs {
            try await service.removeCELRule(ruleID: ruleID)
        }
    }

    func updateAll(_ rules: [CELRuleDefinition], reason: String) async throws {
        let updates = rules.filter { isUserRule($0.id) }
        guard !updates.isEmpty else { return }
        try await authenticate(reason)
        for rule in updates {
            try await service.updateCELRule(rule)
        }
    }

    func replaceAll(ruleIDs oldRuleIDs: [UUID], with newRules: [CELRuleDefinition], reason: String) async throws {
        try await authenticate(reason)
        for ruleID in oldRuleIDs.filter(isUserRule) {
            try await service.removeCELRule(ruleID: ruleID)
        }
        for rule in newRules {
            try await service.addCELRule(rule)
        }
    }

    // MARK: - Private helpers

    private func isUserRule(_ ruleID: UUID) -> Bool {
        userRule(withID: ruleID) != nil
    }

    private func userRule(withID ruleID: UUID) -> CELRuleDefinition? {
        userRules.first { $0.id == ruleID }
    }

    private func normalisedSignature(teamID: String, signingID: String) -> ProcessSignature {
        ProcessSignature(teamID: teamID.isEmpty ? appleTeamID : teamID, signingID: signingID)
    }
}

private extension CELRuleDefinition {
    func replacingEvaluation(_ newEvaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: id,
            title: title,
            ruleDescription: ruleDescription,
            mitreTechniqueIDs: mitreTechniqueIDs,
            appliesPath: appliesPath,
            appliesCondition: appliesCondition,
            evaluation: newEvaluation,
            authorizationSessionDuration: authorizationSessionDuration,
            doubleStarParentMatching: doubleStarParentMatching,
            tests: tests
        )
    }
}
