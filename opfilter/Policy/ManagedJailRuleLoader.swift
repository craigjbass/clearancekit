//
//  ManagedJailRuleLoader.swift
//  opfilter
//
//  Reads the managed JailRules preference delivered via MDM or a manually
//  installed .mobileconfig profile. Follows the same CFPreferencesCopyAppValue
//  pattern as ManagedPolicyLoader.
//
//  Plist / mobileconfig schema — entry in the JailRules array:
//
//    ID                  (string, optional)  — stable UUID string; omit to auto-derive
//    Name                (string, required)  — display name shown in the GUI
//    JailedSignature     (string, required)  — "teamID:signingID" of the jailed process
//    AllowedPathPrefixes (array of strings)  — paths the jailed process may access
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

enum ManagedJailRuleLoader {
    private static let preferencesDomain: CFString = XPCConstants.managedPreferencesDomain as CFString
    private static let jailRulesKey: CFString = "JailRules" as CFString

    static func load() -> ManagedListPreference<JailRule> {
        let preference = parseManagedJailRules(CFPreferencesCopyAppValue(jailRulesKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    static func loadWithSync() -> ManagedListPreference<JailRule> {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private static func logLoadedPreference(_ preference: ManagedListPreference<JailRule>) {
        switch preference {
        case .absent:
            logger.info("ManagedJailRuleLoader: No managed JailRules found — running without managed jail tier")
        case .entries(let rules):
            logger.info("ManagedJailRuleLoader: Loaded \(rules.count, privacy: .public) managed jail rule(s)")
        case .malformed:
            logger.error("ManagedJailRuleLoader: JailRules is not an array — keeping the previous managed jail rules")
        }
    }
}
