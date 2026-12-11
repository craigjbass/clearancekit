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
    /// The app does not have the rule lists, so nothing was sent to opfilter.
    case ruleListUnavailable(CELRuleListUnavailability)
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
    /// The app does not have the rule lists, so nothing was sent to opfilter.
    case ruleListUnavailable(CELRuleListUnavailability)
    /// The rule shape has no place for the clause. Nothing was sent: the
    /// user changes the rule in the CEL rule editor.
    case needsRuleEditor
}

/// A batch change cannot run because the app does not have the rule lists.
struct CELRuleListUnavailableError: LocalizedError, Equatable {
    let reason: CELRuleListUnavailability

    var errorDescription: String? {
        CELRuleListUnavailableText.message(for: reason)
    }
}

/// The user and managed rule lists from the last configured opfilter state.
struct ReceivedCELRuleLists: Equatable {
    let userRules: [CELRuleDefinition]
    let managedRules: [CELRuleDefinition]
}

/// The rule lists, or the reason the app does not have them (AR-34).
enum CELRuleListRead: Equatable {
    case received(ReceivedCELRuleLists)
    case unavailable(CELRuleListUnavailability)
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
    @Published private(set) var ruleListAvailability = CELRuleListAvailability.unavailable(.awaitingFirstState)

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
        ruleListAvailability = CELRuleListAvailability(readiness: list.readiness)
    }

    /// The connection closed or opfilter is not the same build: the lists of
    /// the last connection are no longer known, so the store drops them.
    func ruleListNotReceived(_ reason: CELRuleListUnavailability) {
        userRules = []
        managedRules = []
        compileFailures = []
        usesDeprecatedFAAPolicyKey = false
        ruleListAvailability = .unavailable(reason)
    }

    func readRuleLists() -> CELRuleListRead {
        switch ruleListAvailability {
        case .received:
            return .received(ReceivedCELRuleLists(userRules: userRules, managedRules: managedRules))
        case .unavailable(let reason):
            return .unavailable(reason)
        }
    }

    // MARK: - Mutations (Touch ID, then XPC; the lists change only from the opfilter push)

    func add(_ rule: CELRuleDefinition) async throws {
        try await authenticate(Reason.add)
        try await service.addCELRule(rule)
    }

    func update(_ rule: CELRuleDefinition) async throws -> RuleUpdateOutcome {
        let lists: ReceivedCELRuleLists
        switch readRuleLists() {
        case .received(let received): lists = received
        case .unavailable(let reason): return .ruleListUnavailable(reason)
        }
        guard lists.userRules.contains(where: { $0.id == rule.id }) else { return .ruleNotFound }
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
        let lists: ReceivedCELRuleLists
        switch readRuleLists() {
        case .received(let received): lists = received
        case .unavailable(let reason): return .ruleListUnavailable(reason)
        }
        guard let rule = lists.userRules.first(where: { $0.id == ruleID }) else { return .ruleNotFound }
        guard case .edited(let evaluation) = edit(rule.evaluation) else { return .needsRuleEditor }
        try await authenticate(reason)
        try await service.updateCELRule(rule.replacingEvaluation(evaluation))
        return .allowed
    }

    // MARK: - Batch mutations (one Touch ID prompt for several rules)

    func addAll(_ rules: [CELRuleDefinition], reason: String) async throws {
        let userRuleIDs = try receivedUserRuleIDs()
        let newRules = rules.filter { !userRuleIDs.contains($0.id) }
        guard !newRules.isEmpty else { return }
        try await authenticate(reason)
        for rule in newRules {
            try await service.addCELRule(rule)
        }
    }

    func removeAll(ruleIDs: [UUID], reason: String) async throws {
        let userRuleIDs = try receivedUserRuleIDs()
        let presentIDs = ruleIDs.filter(userRuleIDs.contains)
        guard !presentIDs.isEmpty else { return }
        try await authenticate(reason)
        for ruleID in presentIDs {
            try await service.removeCELRule(ruleID: ruleID)
        }
    }

    func updateAll(_ rules: [CELRuleDefinition], reason: String) async throws {
        let userRuleIDs = try receivedUserRuleIDs()
        let updates = rules.filter { userRuleIDs.contains($0.id) }
        guard !updates.isEmpty else { return }
        try await authenticate(reason)
        for rule in updates {
            try await service.updateCELRule(rule)
        }
    }

    func replaceAll(ruleIDs oldRuleIDs: [UUID], with newRules: [CELRuleDefinition], reason: String) async throws {
        let userRuleIDs = try receivedUserRuleIDs()
        try await authenticate(reason)
        for ruleID in oldRuleIDs.filter(userRuleIDs.contains) {
            try await service.removeCELRule(ruleID: ruleID)
        }
        for rule in newRules {
            try await service.addCELRule(rule)
        }
    }

    // MARK: - Private helpers

    /// A batch decides which rules to send from the user rules, so it
    /// refuses to run on a list that has not arrived (AR-34).
    private func receivedUserRuleIDs() throws(CELRuleListUnavailableError) -> Set<UUID> {
        switch readRuleLists() {
        case .received(let lists):
            return Set(lists.userRules.map(\.id))
        case .unavailable(let reason):
            throw CELRuleListUnavailableError(reason: reason)
        }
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
