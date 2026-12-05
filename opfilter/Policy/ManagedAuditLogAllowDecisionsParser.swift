//
//  ManagedAuditLogAllowDecisionsParser.swift
//  opfilter
//
//  Parses the MDM-delivered AuditLogAllowDecisions value. Separated from
//  ManagedAuditLogAllowDecisionsLoader so the parsing logic can be run in
//  tests without a CFPreferences layer.
//

import CoreFoundation

enum ManagedAuditLogAllowDecisionsPreference: Equatable {
    case absent
    case allowDecisions(AuditLogAllowDecisions)
    case malformed

    // A malformed profile value keeps allow decisions out of the audit log,
    // so a bad profile never makes the audit log write more than the default.
    var profileAllowDecisions: AuditLogAllowDecisions? {
        switch self {
        case .absent: return nil
        case .allowDecisions(let allowDecisions): return allowDecisions
        case .malformed: return .omitted
        }
    }
}

// Only a plist boolean is accepted. An integer such as 1 is malformed, because
// NSNumber would otherwise bridge it to `true`.
func parseManagedAuditLogAllowDecisions(_ value: Any?) -> ManagedAuditLogAllowDecisionsPreference {
    guard let value else { return .absent }
    let preferenceValue = value as CFTypeRef
    guard CFGetTypeID(preferenceValue) == CFBooleanGetTypeID() else { return .malformed }
    let isLogged = CFBooleanGetValue((preferenceValue as! CFBoolean))
    return .allowDecisions(isLogged ? .logged : .omitted)
}
