//
//  ManagedDisabledBaselineAllowlistLoader.swift
//  opfilter
//
//  Reads the managed DisabledBaselineAllowlist preference delivered via MDM or
//  a manually installed .mobileconfig profile. The preference is an array of
//  signing IDs. Each baseline allowlist entry with one of these signing IDs is
//  removed from the global allowlist, so the process gets the normal rule
//  checks.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

enum ManagedDisabledBaselineAllowlistLoader {
    private static let preferencesDomain: CFString = XPCConstants.managedPreferencesDomain as CFString
    private static let disabledBaselineKey: CFString = "DisabledBaselineAllowlist" as CFString

    static func load() -> ManagedDisabledBaselineAllowlistPreference {
        let preference = parseManagedDisabledBaselineAllowlist(CFPreferencesCopyAppValue(disabledBaselineKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    static func loadWithSync() -> ManagedDisabledBaselineAllowlistPreference {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private static func logLoadedPreference(_ preference: ManagedDisabledBaselineAllowlistPreference) {
        switch preference {
        case .absent:
            logger.info("ManagedDisabledBaselineAllowlistLoader: No managed DisabledBaselineAllowlist found — all baseline allowlist entries apply")
        case .signingIDs(let signingIDs):
            logger.info("ManagedDisabledBaselineAllowlistLoader: Disabled \(signingIDs.count, privacy: .public) baseline allowlist signing ID(s): \(signingIDs.sorted().joined(separator: ", "), privacy: .public)")
        case .malformed:
            logger.error("ManagedDisabledBaselineAllowlistLoader: DisabledBaselineAllowlist is not an array — keeping the previous disabled baseline entries")
        }
    }
}
