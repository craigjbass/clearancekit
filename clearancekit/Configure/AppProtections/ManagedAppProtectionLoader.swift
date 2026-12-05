//
//  ManagedAppProtectionLoader.swift
//  clearancekit
//
//  Reads the managed AppProtections preference delivered via MDM or a manually
//  installed .mobileconfig profile. Uses CFPreferencesCopyAppValue which reads
//  the merged preferences layer including managed profiles.
//
//  Plist / mobileconfig schema — entry in the AppProtections array:
//
//    ID        (string, optional)  — stable UUID; omit to auto-derive from AppName.
//                                    Always generate with `uuidgen`, never invent values.
//    AppName   (string, required)  — display name shown in the clearancekit GUI.
//    BundleID  (string, optional)  — application bundle identifier, used to look
//                                    up the app icon when the app is installed locally.
//    RuleIDs   (array of strings)  — UUIDs of FAAPolicy rules (from the FAAPolicy
//                                    preference key) that belong to this protection.
//                                    Each UUID must match the ID of a FAAPolicy entry.
//                                    Always generate with `uuidgen`.
//

import AppKit
import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit", category: "managed-app-protection-loader")

enum ManagedAppProtectionLoader {
    private static let preferencesDomain: CFString = XPCConstants.managedPreferencesDomain as CFString
    private static let appProtectionsKey: CFString = "AppProtections" as CFString

    /// Reads the managed AppProtections from CFPreferences.
    static func load() -> [AppProtection] {
        guard let raw = CFPreferencesCopyAppValue(appProtectionsKey, preferencesDomain) as? [[String: Any]] else {
            return []
        }
        let protections = raw.compactMap(parse)
        logger.info("ManagedAppProtectionLoader: Loaded \(protections.count, privacy: .public) managed app protection(s)")
        return protections
    }

    // MARK: - Private

    private static func parse(_ dict: [String: Any]) -> AppProtection? {
        guard let appName = dict["AppName"] as? String, !appName.isEmpty else {
            logger.error("ManagedAppProtectionLoader: Skipping entry with missing or empty AppName")
            return nil
        }

        guard let ruleIDStrings = dict["RuleIDs"] as? [String] else {
            logger.error("ManagedAppProtectionLoader: Skipping '\(appName, privacy: .private)' — missing RuleIDs")
            return nil
        }

        let ruleIDs = ruleIDStrings.compactMap { UUID(uuidString: $0) }
        guard !ruleIDs.isEmpty else {
            logger.error("ManagedAppProtectionLoader: Skipping '\(appName, privacy: .private)' — no valid UUIDs in RuleIDs")
            return nil
        }

        let id: UUID
        if let idString = dict["ID"] as? String, let parsed = UUID(uuidString: idString) {
            id = parsed
        } else {
            id = uuidV5(namespace: uuidV5URLNamespace, name: appName)
        }

        let bundleID = dict["BundleID"] as? String ?? ""

        return AppProtection(
            id: id,
            appName: appName,
            appBundlePath: appBundlePath(for: bundleID),
            bundleID: bundleID,
            ruleIDs: ruleIDs,
            // MDM-delivered protections are always active — they are enforced by
            // the FAAPolicy rules they reference and cannot be toggled in the GUI.
            isEnabled: true,
            snapshotRules: nil
        )
    }

    private static func appBundlePath(for bundleID: String) -> String {
        guard !bundleID.isEmpty else { return "" }
        return NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID)?.path ?? ""
    }
}
