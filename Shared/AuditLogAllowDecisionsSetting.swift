//
//  AuditLogAllowDecisionsSetting.swift
//  clearancekit
//
//  Decides whether the audit log writes a line for an allowed file access,
//  from the profile value and the user value.
//

import Foundation

enum AuditLogAllowDecisions: String, Codable, Equatable, Sendable {
    case omitted
    case logged
}

struct AuditLogAllowDecisionsSetting: Codable, Equatable, Sendable {
    let managedAllowDecisions: AuditLogAllowDecisions?
    let userAllowDecisions: AuditLogAllowDecisions

    var effectiveAllowDecisions: AuditLogAllowDecisions {
        managedAllowDecisions ?? userAllowDecisions
    }

    var control: AuditLogPrivacyControl {
        managedAllowDecisions == nil ? .user : .profile
    }
}
