//
//  ManagedAuditLogSensitiveFieldsParser.swift
//  opfilter
//
//  Parses the MDM-delivered AuditLogSensitiveFieldsPublic value. Separated from
//  ManagedAuditLogSensitiveFieldsLoader so the parsing logic can be run in
//  tests without a CFPreferences layer.
//

import CoreFoundation

enum ManagedAuditLogSensitiveFieldsPreference: Equatable {
    case absent
    case sensitiveFields(AuditLogSensitiveFields)
    case malformed

    // A malformed profile value keeps the sensitive fields redacted, so a bad
    // profile never makes the audit log show more than the default.
    var profileSensitiveFields: AuditLogSensitiveFields? {
        switch self {
        case .absent: return nil
        case .sensitiveFields(let sensitiveFields): return sensitiveFields
        case .malformed: return .redacted
        }
    }
}

// Only a plist boolean is accepted. An integer such as 1 is malformed, because
// NSNumber would otherwise bridge it to `true`.
func parseManagedAuditLogSensitiveFieldsPublic(_ value: Any?) -> ManagedAuditLogSensitiveFieldsPreference {
    guard let value else { return .absent }
    let preferenceValue = value as CFTypeRef
    guard CFGetTypeID(preferenceValue) == CFBooleanGetTypeID() else { return .malformed }
    let isPublic = CFBooleanGetValue((preferenceValue as! CFBoolean))
    return .sensitiveFields(isPublic ? .visible : .redacted)
}
