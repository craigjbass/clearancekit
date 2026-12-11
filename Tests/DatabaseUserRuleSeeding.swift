//
//  DatabaseUserRuleSeeding.swift
//  clearancekitTests
//

// `Database` has no plain save for `user_rules` since the stored user rules
// moved to `user_cel_rules` (#207). A signature issue resolution is the one
// write left that stores FAARule rows, so the tests seed the table through it.
extension Database {
    @discardableResult
    func seedUserRules(_ rules: [FAARule]) -> TransactionOutcome {
        saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .replace(rules),
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            userCELRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        ))
    }
}
