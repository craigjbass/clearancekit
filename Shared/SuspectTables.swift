//
//  SuspectTables.swift
//  clearancekit
//

import Foundation

/// Signed tables whose signature failed to verify, held back until the user
/// approves or clears them. A nil table verified; an empty table is suspect
/// and has no rows, and still needs a new signature.
struct SuspectTables: Codable {
    var userRules: [FAARule]?
    var userAllowlist: [AllowlistEntry]?
    var userAncestorAllowlist: [AncestorAllowlistEntry]?
    var userQuietList: [QuietListEntry]?
    var userJailRules: [JailRule]?
    var featureFlags: [FeatureFlag]?
    var bundleUpdaterSignatures: [BundleUpdaterSignature]?

    var isEmpty: Bool {
        userRules == nil
            && userAllowlist == nil
            && userAncestorAllowlist == nil
            && userQuietList == nil
            && userJailRules == nil
            && featureFlags == nil
            && bundleUpdaterSignatures == nil
    }

    var entryCount: Int {
        (userRules?.count ?? 0)
            + (userAllowlist?.count ?? 0)
            + (userAncestorAllowlist?.count ?? 0)
            + (userQuietList?.count ?? 0)
            + (userJailRules?.count ?? 0)
            + (featureFlags?.count ?? 0)
            + (bundleUpdaterSignatures?.count ?? 0)
    }
}
