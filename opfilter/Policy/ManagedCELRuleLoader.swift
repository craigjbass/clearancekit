//
//  ManagedCELRuleLoader.swift
//  opfilter
//
//  Reads the managed CELRules preference delivered via MDM or a manually
//  installed .mobileconfig profile. Follows the same CFPreferencesCopyAppValue
//  pattern as ManagedPolicyLoader.
//
//  Plist / mobileconfig schema — entry in the CELRules array:
//
//    ID                          (string, optional)  — stable UUID string; omit to
//                                                       auto-derive from
//                                                       AppliesPath and Title
//    Title                       (string, required)  — non-empty display name
//    Description                 (string, optional)
//    MITRE                       (array of strings, optional) — technique IDs
//                                                       such as "T1556.003"
//    AppliesPath                 (string, required)  — absolute path or glob; an
//                                                       invalid pattern is listed
//                                                       and not enforced
//    AppliesWhen                 (string, optional)  — CEL condition; any other
//                                                       type denies all access
//                                                       to AppliesPath
//    Evaluate                    (string, required)  — CEL expression
//    AuthorizationSessionSeconds (number, optional)  — finite and above zero;
//                                                       any other value gives 300
//    DoubleStarParentMatching    (string, optional)  — "all_nested_directories"
//                                                       or "stop_at_double_star".
//                                                       Omit, or give any other
//                                                       value, to use
//                                                       all_nested_directories
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

enum ManagedCELRuleLoader {
    private static let preferencesDomain: CFString = XPCConstants.managedPreferencesDomain as CFString
    private static let celRulesKey: CFString = "CELRules" as CFString

    static func load() -> ManagedListPreference<CELRuleDefinition> {
        let preference = parseManagedCELRules(CFPreferencesCopyAppValue(celRulesKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    static func loadWithSync() -> ManagedListPreference<CELRuleDefinition> {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private static func logLoadedPreference(_ preference: ManagedListPreference<CELRuleDefinition>) {
        switch preference {
        case .absent:
            logger.info("ManagedCELRuleLoader: No managed CELRules found — running without managed CEL rules")
        case .entries(let definitions):
            logger.info("ManagedCELRuleLoader: Loaded \(definitions.count, privacy: .public) managed CEL rule(s)")
            for definition in definitions where allowRisk(for: definition) != .noKnownRisk {
                logger.warning("ManagedCELRuleLoader: Managed CEL rule \(definition.id.uuidString, privacy: .public) allows \(allowRisk(for: definition).subject, privacy: .public) — it can read the protected files of this rule")
            }
        case .malformed:
            logger.error("ManagedCELRuleLoader: CELRules is not an array — keeping the previous managed CEL rules")
        }
    }
}
