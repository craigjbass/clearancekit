//
//  PostRespondOutputs.swift
//  opfilter
//
//  The output ports that PostRespondHandler writes each decision to.
//

import Foundation

protocol AuditLogging {
    func log(_ decision: PolicyDecision, for fileEvent: FileAuthEvent, ancestors: [AncestorInfo], dwellNanoseconds: UInt64, operationID: UUID, sensitiveFields: AuditLogSensitiveFields)
}

protocol TTYDenialNotifying {
    func writeDenial(path: String, ttyPath: String?)
}

extension AuditLogger: AuditLogging {
    func log(_ decision: PolicyDecision, for fileEvent: FileAuthEvent, ancestors: [AncestorInfo], dwellNanoseconds: UInt64, operationID: UUID, sensitiveFields: AuditLogSensitiveFields) {
        log(entry(decision, for: fileEvent, ancestors: ancestors, dwellNanoseconds: dwellNanoseconds, operationID: operationID), sensitiveFields: sensitiveFields)
    }
}
extension TTYNotifier: TTYDenialNotifying {}
