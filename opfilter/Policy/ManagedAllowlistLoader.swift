//
//  ManagedAllowlistLoader.swift
//  opfilter
//
//  Reads the managed GlobalAllowlist preference delivered via MDM or a manually
//  installed .mobileconfig profile. Follows the same CFPreferencesCopyAppValue
//  pattern as ManagedPolicyLoader.
//
//  Plist / mobileconfig schema — entry in the GlobalAllowlist array:
//
//    ID             (string, optional)  — stable UUID string; omit to auto-derive
//    SigningID      (string)            — match by signing ID; OR
//    ProcessPath    (string)            — match by executable path
//    PlatformBinary (bool)              — if true, process must have empty team ID
//    TeamID         (string, optional)  — additional team constraint when !PlatformBinary
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

enum ManagedAllowlistLoader {
    private static let preferencesDomain: CFString = XPCConstants.managedPreferencesDomain as CFString
    private static let allowlistKey: CFString = "GlobalAllowlist" as CFString

    static func load() -> ManagedListPreference<AllowlistEntry> {
        let preference = parseManagedAllowlist(CFPreferencesCopyAppValue(allowlistKey, preferencesDomain))
        logLoadedPreference(preference)
        return preference
    }

    static func loadWithSync() -> ManagedListPreference<AllowlistEntry> {
        CFPreferencesAppSynchronize(preferencesDomain)
        return load()
    }

    private static func logLoadedPreference(_ preference: ManagedListPreference<AllowlistEntry>) {
        switch preference {
        case .absent:
            logger.info("ManagedAllowlistLoader: No managed GlobalAllowlist found — running without managed allowlist tier")
        case .entries(let entries):
            logger.info("ManagedAllowlistLoader: Loaded \(entries.count, privacy: .public) managed allowlist entry/entries")
            for entry in managedAllowlistEntriesWithRisk(entries) {
                logger.warning("ManagedAllowlistLoader: Managed allowlist entry \(entry.id.uuidString, privacy: .public) allows \(allowRisk(for: entry).subject, privacy: .public) — it can read protected files through this entry")
            }
        case .malformed:
            logger.error("ManagedAllowlistLoader: GlobalAllowlist is not an array — keeping the previous managed allowlist")
        }
    }
}
