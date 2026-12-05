//
//  AuditLogPrivacyServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter write that `AuditLogPrivacyStore` sends. The method returns
/// when opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol AuditLogPrivacyServiceProtocol: AnyObject {
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws
}
