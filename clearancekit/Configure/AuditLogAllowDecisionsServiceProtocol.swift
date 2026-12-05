//
//  AuditLogAllowDecisionsServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter write that `AuditLogAllowDecisionsStore` sends. The method
/// returns when opfilter confirms the write, and throws `PolicyServiceError`
/// when the write did not apply.
@MainActor
protocol AuditLogAllowDecisionsServiceProtocol: AnyObject {
    func setAuditLogAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) async throws
}
