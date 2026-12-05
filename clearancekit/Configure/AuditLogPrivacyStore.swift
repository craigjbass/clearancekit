//
//  AuditLogPrivacyStore.swift
//  clearancekit
//
//  Holds the audit log privacy setting that opfilter pushes, and sends the
//  user's changes to opfilter.
//

import Foundation
import Combine

@MainActor
final class AuditLogPrivacyStore: ObservableObject {
    static let shared = AuditLogPrivacyStore(
        service: XPCClient.shared,
        authenticate: { try await BiometricAuth.authenticate(reason: $0) }
    )

    /// `nil` until opfilter pushes the setting after a connect.
    @Published private(set) var setting: AuditLogPrivacySetting?

    private let service: AuditLogPrivacyServiceProtocol
    private let authenticate: Authenticate

    init(service: AuditLogPrivacyServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    func receivedSetting(_ setting: AuditLogPrivacySetting) {
        self.setting = setting
    }

    func setUserSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws {
        try await authenticate(authenticationReason(for: sensitiveFields))
        try await service.setAuditLogSensitiveFields(sensitiveFields)
    }

    private func authenticationReason(for sensitiveFields: AuditLogSensitiveFields) -> String {
        switch sensitiveFields {
        case .visible: return "Show file paths and user names in the system log"
        case .redacted: return "Hide file paths and user names in the system log"
        }
    }
}
