//
//  AuditLogPrivacySetting.swift
//  clearancekit
//
//  Decides whether the audit log shows file paths, process paths and user
//  names, from the profile value and the user value.
//

import Foundation

enum AuditLogSensitiveFields: String, Codable, Equatable, Sendable {
    case redacted
    case visible
}

enum AuditLogPrivacyControl: Equatable, Sendable {
    case profile
    case user
}

struct AuditLogPrivacySetting: Codable, Equatable, Sendable {
    let managedSensitiveFields: AuditLogSensitiveFields?
    let userSensitiveFields: AuditLogSensitiveFields

    var effectiveSensitiveFields: AuditLogSensitiveFields {
        managedSensitiveFields ?? userSensitiveFields
    }

    var control: AuditLogPrivacyControl {
        managedSensitiveFields == nil ? .user : .profile
    }
}
