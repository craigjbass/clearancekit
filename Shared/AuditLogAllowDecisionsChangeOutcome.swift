//
//  AuditLogAllowDecisionsChangeOutcome.swift
//  clearancekit
//
//  The reply that opfilter sends for a change to the audit log allow
//  decisions setting.
//

import Foundation

enum AuditLogAllowDecisionsChangeOutcome: String, Codable, Equatable, Sendable {
    case applied
    case serviceNotConfigured
    case malformedRequest
}
