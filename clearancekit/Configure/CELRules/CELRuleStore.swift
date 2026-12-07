//
//  CELRuleStore.swift
//  clearancekit
//

import Foundation
import Combine

enum CELRuleSaveMode {
    case add
    case update
}

@MainActor
final class CELRuleStore: ObservableObject {
    private enum Reason {
        static let add = "Add a CEL rule"
        static let update = "Update a CEL rule"
        static let remove = "Remove a CEL rule"
        static let turnOffEngine = "Turn off the CEL engine"
    }

    private let service: CELRuleServiceProtocol
    private let authenticate: Authenticate

    init(service: CELRuleServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    func save(_ definition: CELRuleDefinition, mode: CELRuleSaveMode) async throws {
        switch mode {
        case .add:
            try await authenticate(Reason.add)
            try await service.addCELRule(definition)
        case .update:
            try await authenticate(Reason.update)
            try await service.updateCELRule(definition)
        }
    }

    func remove(_ definition: CELRuleDefinition) async throws {
        try await authenticate(Reason.remove)
        try await service.removeCELRule(ruleID: definition.id)
    }

    // Turning the engine off stops enforcement of every CEL rule, so it needs
    // Touch ID. Turning it on adds enforcement, so it does not.
    func setEngineMode(_ mode: CELEngineMode) async throws {
        switch mode {
        case .celDecides:
            try await service.setCELEngineDecides(true)
        case .currentEngineDecides:
            try await authenticate(Reason.turnOffEngine)
            try await service.setCELEngineDecides(false)
        }
    }
}
