//
//  ManagedCELEngineDecidesParser.swift
//  opfilter
//
//  Parses the MDM-delivered CELEngineDecides value. Separated from
//  ManagedCELEngineDecidesLoader so the parsing logic can be run in tests
//  without a CFPreferences layer.
//

import CoreFoundation

enum ManagedCELEngineDecidesPreference: Equatable {
    case absent
    case lockedOn
    case falseIgnored
    case malformed

    // A profile can only lock the CEL engine on. A false or malformed value
    // leaves the user setting in force.
    var profileManagement: CELEngineManagement {
        switch self {
        case .lockedOn: return .lockedOnByProfile
        case .absent, .falseIgnored, .malformed: return .userSetting
        }
    }
}

// Only a plist boolean is accepted. An integer such as 1 is malformed, because
// NSNumber would otherwise bridge it to `true`.
func parseManagedCELEngineDecides(_ value: Any?) -> ManagedCELEngineDecidesPreference {
    guard let value else { return .absent }
    let preferenceValue = value as CFTypeRef
    guard CFGetTypeID(preferenceValue) == CFBooleanGetTypeID() else { return .malformed }
    let locksOn = CFBooleanGetValue((preferenceValue as! CFBoolean))
    return locksOn ? .lockedOn : .falseIgnored
}
