//
//  ClearanceKitMobileconfigExporter.swift
//  clearancekit
//
//  Serialises selected policy, app protection, jail, and allowlist data into
//  a ClearanceKit-compatible MDM .mobileconfig profile.
//
//  The produced profile follows the com.apple.ManagedClient.preferences payload
//  type so cfprefsd writes the values to the uk.craigbass.clearancekit managed
//  preferences domain, where opfilter reads them via CFPreferences.
//

import Foundation

enum ClearanceKitMobileconfigExporter {

    static func export(
        rules: [CELRuleDefinition],
        protections: [AppProtection],
        jailRules: [JailRule],
        allowlistEntries: [AllowlistEntry],
        ancestorAllowlistEntries: [AncestorAllowlistEntry] = []
    ) throws -> Data {
        var settings: [String: Any] = [:]

        if !rules.isEmpty {
            settings["CELRules"] = rules.map(celRuleDict)
        }
        if !protections.isEmpty {
            settings["AppProtections"] = protections.map(appProtectionDict)
        }
        if !jailRules.isEmpty {
            settings["JailRules"] = jailRules.map(jailRuleDict)
        }
        if !allowlistEntries.isEmpty {
            settings["GlobalAllowlist"] = allowlistEntries.map(allowlistEntryDict)
        }
        if !ancestorAllowlistEntries.isEmpty {
            settings["GlobalAncestorAllowlist"] = ancestorAllowlistEntries.map(ancestorAllowlistEntryDict)
        }

        let innerPayload: [String: Any] = [
            "PayloadType": "com.apple.ManagedClient.preferences",
            "PayloadDisplayName": "clearancekit Policy",
            "PayloadIdentifier": "uk.craigbass.clearancekit.managed-policy.preferences",
            "PayloadUUID": UUID().uuidString,
            "PayloadVersion": 1,
            "PayloadContent": [
                XPCConstants.managedPreferencesDomain: [
                    "Forced": [
                        ["mcx_preference_settings": settings]
                    ]
                ]
            ] as [String: Any],
        ]

        let profile: [String: Any] = [
            "PayloadContent": [innerPayload],
            "PayloadDescription": "ClearanceKit managed policy exported from the GUI",
            "PayloadDisplayName": "ClearanceKit Managed Policy",
            "PayloadIdentifier": "uk.craigbass.clearancekit.managed-policy",
            "PayloadOrganization": "",
            "PayloadScope": "System",
            "PayloadType": "Configuration",
            "PayloadUUID": UUID().uuidString,
            "PayloadVersion": 1,
        ]

        return try PropertyListSerialization.data(fromPropertyList: profile, format: .xml, options: 0)
    }

    // MARK: - Dict builders

    // Keys match opfilter/Policy/ManagedCELRuleParser.swift.
    private static func celRuleDict(_ rule: CELRuleDefinition) -> [String: Any] {
        var dict: [String: Any] = [
            "ID": rule.id.uuidString,
            "Title": rule.title,
            "AppliesPath": rule.appliesPath,
            "Evaluate": rule.evaluation,
            "AuthorizationSessionSeconds": rule.authorizationSessionDuration,
        ]
        if !rule.ruleDescription.isEmpty {
            dict["Description"] = rule.ruleDescription
        }
        if !rule.mitreTechniqueIDs.isEmpty {
            dict["MITRE"] = rule.mitreTechniqueIDs.map(\.identifier)
        }
        if let appliesCondition = rule.appliesCondition {
            dict["AppliesWhen"] = appliesCondition
        }
        switch rule.doubleStarParentMatching {
        case .allNestedDirectories: break
        case .stopAtDoubleStar: dict["DoubleStarParentMatching"] = rule.doubleStarParentMatching.rawValue
        }
        return dict
    }

    private static func appProtectionDict(_ protection: AppProtection) -> [String: Any] {
        var dict: [String: Any] = [
            "ID": protection.id.uuidString,
            "AppName": protection.appName,
            "RuleIDs": protection.ruleIDs.map(\.uuidString),
        ]
        if !protection.bundleID.isEmpty {
            dict["BundleID"] = protection.bundleID
        }
        return dict
    }

    private static func jailRuleDict(_ rule: JailRule) -> [String: Any] {
        var dict: [String: Any] = [
            "ID": rule.id.uuidString,
            "Name": rule.name,
            "JailedSignature": "\(rule.jailedSignature.teamID):\(rule.jailedSignature.signingID)",
        ]
        if !rule.allowedPathPrefixes.isEmpty {
            dict["AllowedPathPrefixes"] = rule.allowedPathPrefixes
        }
        return dict
    }

    private static func allowlistEntryDict(_ entry: AllowlistEntry) -> [String: Any] {
        var dict: [String: Any] = ["ID": entry.id.uuidString]
        if !entry.signingID.isEmpty  { dict["SigningID"]   = entry.signingID }
        if !entry.processPath.isEmpty { dict["ProcessPath"] = entry.processPath }
        if entry.platformBinary {
            dict["PlatformBinary"] = true
        } else if !entry.teamID.isEmpty {
            dict["TeamID"] = entry.teamID
        }
        return dict
    }

    private static func ancestorAllowlistEntryDict(_ entry: AncestorAllowlistEntry) -> [String: Any] {
        var dict: [String: Any] = ["ID": entry.id.uuidString]
        if !entry.signingID.isEmpty  { dict["SigningID"]   = entry.signingID }
        if !entry.processPath.isEmpty { dict["ProcessPath"] = entry.processPath }
        if entry.platformBinary {
            dict["PlatformBinary"] = true
        } else if !entry.teamID.isEmpty {
            dict["TeamID"] = entry.teamID
        }
        return dict
    }
}
