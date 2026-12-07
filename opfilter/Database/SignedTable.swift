//
//  SignedTable.swift
//  opfilter
//
//  The closed set of tables that carry a row in data_signatures.
//

enum SignedTable: CaseIterable {
    case userRules
    case userAllowlist
    case userAncestorAllowlist
    case userQuietList
    case userJailRules
    case userCELRules
    case featureFlags
    case bundleUpdaterSignatures
    case userDisabledBaselineAllowlist

    var name: String {
        switch self {
        case .userRules:                     "user_rules"
        case .userAllowlist:                 "user_allowlist"
        case .userAncestorAllowlist:         "user_ancestor_allowlist"
        case .userQuietList:                 "user_quiet_list"
        case .userJailRules:                 "user_jail_rules"
        case .userCELRules:                  "user_cel_rules"
        case .featureFlags:                  "feature_flags"
        case .bundleUpdaterSignatures:       "bundle_updater_signatures"
        case .userDisabledBaselineAllowlist: "user_disabled_baseline_allowlist"
        }
    }

    /// SQLite cannot bind a table name, so each case gives its own fixed SQL.
    var anyRowQuery: String {
        switch self {
        case .userRules:                     "SELECT 1 FROM user_rules LIMIT 1"
        case .userAllowlist:                 "SELECT 1 FROM user_allowlist LIMIT 1"
        case .userAncestorAllowlist:         "SELECT 1 FROM user_ancestor_allowlist LIMIT 1"
        case .userQuietList:                 "SELECT 1 FROM user_quiet_list LIMIT 1"
        case .userJailRules:                 "SELECT 1 FROM user_jail_rules LIMIT 1"
        case .userCELRules:                  "SELECT 1 FROM user_cel_rules LIMIT 1"
        case .featureFlags:                  "SELECT 1 FROM feature_flags LIMIT 1"
        case .bundleUpdaterSignatures:       "SELECT 1 FROM bundle_updater_signatures LIMIT 1"
        case .userDisabledBaselineAllowlist: "SELECT 1 FROM user_disabled_baseline_allowlist LIMIT 1"
        }
    }

    var deleteAllStatement: String {
        switch self {
        case .userRules:                     "DELETE FROM user_rules"
        case .userAllowlist:                 "DELETE FROM user_allowlist"
        case .userAncestorAllowlist:         "DELETE FROM user_ancestor_allowlist"
        case .userQuietList:                 "DELETE FROM user_quiet_list"
        case .userJailRules:                 "DELETE FROM user_jail_rules"
        case .userCELRules:                  "DELETE FROM user_cel_rules"
        case .featureFlags:                  "DELETE FROM feature_flags"
        case .bundleUpdaterSignatures:       "DELETE FROM bundle_updater_signatures"
        case .userDisabledBaselineAllowlist: "DELETE FROM user_disabled_baseline_allowlist"
        }
    }
}
