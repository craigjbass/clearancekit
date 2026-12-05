//
//  AuditLogPrivacyChangeOutcome.swift
//  clearancekit
//
//  The reply that opfilter sends for a change to the audit log privacy setting.
//

import Foundation

enum AuditLogPrivacyChangeOutcome: String, Codable, Equatable, Sendable {
    case applied
    case serviceNotConfigured
    case malformedRequest
}
