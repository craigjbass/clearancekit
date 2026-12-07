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

/// Sends CEL rule writes to opfilter after Touch ID. The rule list comes from
/// the opfilter push to `XPCClient`, so this store holds no rules.
@MainActor
final class CELRuleStore: ObservableObject {
    private enum Reason {
        static let add = "Add a CEL rule"
        static let update = "Update a CEL rule"
        static let remove = "Remove a CEL rule"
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
}
