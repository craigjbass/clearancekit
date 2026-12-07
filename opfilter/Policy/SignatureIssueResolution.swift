//
//  SignatureIssueResolution.swift
//  opfilter
//
//  The table contents that one approve or reject of a signature issue
//  writes. A table that had no suspect contents keeps its rows.
//

enum TableReplacement<Row> {
    case keep
    case replace([Row])
}

extension TableReplacement: Equatable where Row: Equatable {}

enum SignatureIssueDecision: Equatable {
    case approve
    case reject
}

struct SignatureIssueResolution {
    let userRules: TableReplacement<FAARule>
    let userAllowlist: TableReplacement<AllowlistEntry>
    let userAncestorAllowlist: TableReplacement<AncestorAllowlistEntry>
    let userQuietList: TableReplacement<QuietListEntry>
    let userJailRules: TableReplacement<JailRule>
    let userCELRules: TableReplacement<CELRuleDefinition>
    let bundleUpdaterSignatures: TableReplacement<BundleUpdaterSignature>
    let userDisabledBaselineSigningIDs: TableReplacement<String>
    let featureFlags: TableReplacement<FeatureFlag>
}

/// Suspect contents for one table, or nil when the table verified.
/// Approve writes the suspect contents back with a new signature. Reject
/// discards them and writes an empty table. An empty feature flag table
/// gives the protective value of each flag.
func tableReplacement<Row>(
    forSuspect suspectRows: [Row]?,
    decision: SignatureIssueDecision
) -> TableReplacement<Row> {
    guard let suspectRows else { return .keep }
    switch decision {
    case .approve:
        return .replace(suspectRows)
    case .reject:
        return .replace([])
    }
}
