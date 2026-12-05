//
//  AuditLogAllowDecisionsStore.swift
//  clearancekit
//
//  Holds the audit log allow decisions setting that opfilter pushes, and
//  sends the user's changes to opfilter.
//

import Foundation
import Combine

@MainActor
final class AuditLogAllowDecisionsStore: ObservableObject {
    /// `nil` until opfilter pushes the setting after a connect.
    @Published private(set) var setting: AuditLogAllowDecisionsSetting?

    private let service: AuditLogAllowDecisionsServiceProtocol
    private let authenticate: Authenticate

    init(service: AuditLogAllowDecisionsServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    func receivedSetting(_ setting: AuditLogAllowDecisionsSetting) {
        self.setting = setting
    }

    func setUserAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) async throws {
        try await authenticate(authenticationReason(for: allowDecisions))
        try await service.setAuditLogAllowDecisions(allowDecisions)
    }

    private func authenticationReason(for allowDecisions: AuditLogAllowDecisions) -> String {
        switch allowDecisions {
        case .logged: return "Log allowed file access in the system log"
        case .omitted: return "Stop logging allowed file access in the system log"
        }
    }
}
