//
//  ManagedDisabledBaselineAllowlistParser.swift
//  opfilter
//
//  Parses the MDM-delivered DisabledBaselineAllowlist value. Separated from
//  ManagedDisabledBaselineAllowlistLoader so the parsing logic can be run in
//  tests without a CFPreferences layer.
//

import Foundation

enum ManagedDisabledBaselineAllowlistPreference: Equatable {
    case absent
    case signingIDs(Set<String>)
    case malformed

    func resolved(keeping previous: Set<String>) -> Set<String> {
        switch self {
        case .absent: return []
        case .signingIDs(let signingIDs): return signingIDs
        case .malformed: return previous
        }
    }
}

func parseManagedDisabledBaselineAllowlist(_ value: Any?) -> ManagedDisabledBaselineAllowlistPreference {
    guard let value else { return .absent }
    guard let items = value as? [Any] else { return .malformed }
    let signingIDs = items
        .compactMap { $0 as? String }
        .filter { !$0.isEmpty }
    return .signingIDs(Set(signingIDs))
}
