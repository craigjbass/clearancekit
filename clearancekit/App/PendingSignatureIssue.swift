//
//  PendingSignatureIssue.swift
//  clearancekit
//

import Foundation

struct PendingSignatureIssue: Identifiable, Equatable {
    let id = UUID()
    let suspectRules: [FAARule]
    let suspectAllowlist: [AllowlistEntry]
    let suspectAncestorAllowlist: [AncestorAllowlistEntry]
    let suspectQuietList: [QuietListEntry]
    let suspectJailRules: [JailRule]
    let suspectBundleUpdaterSignatures: [BundleUpdaterSignature]
    let suspectDisabledBaselineSigningIDs: [String]

    /// An older opfilter sends only the rules and the allowlist. A table
    /// with no data decodes as empty.
    init(decoding notification: SignatureIssueNotification) throws(DecodingError) {
        suspectRules = try decodedRows(notification.suspectRulesData)
        suspectAllowlist = try decodedRows(notification.suspectAllowlistData)
        suspectAncestorAllowlist = try decodedRows(notification.suspectAncestorAllowlistData)
        suspectQuietList = try decodedRows(notification.suspectQuietListData)
        suspectJailRules = try decodedRows(notification.suspectJailRulesData)
        suspectBundleUpdaterSignatures = try decodedRows(notification.suspectBundleUpdaterSignaturesData)
        suspectDisabledBaselineSigningIDs = try decodedRows(notification.suspectDisabledBaselineSigningIDsData)
    }

    var hasSuspectData: Bool {
        !suspectRules.isEmpty
            || !suspectAllowlist.isEmpty
            || !suspectAncestorAllowlist.isEmpty
            || !suspectQuietList.isEmpty
            || !suspectJailRules.isEmpty
            || !suspectBundleUpdaterSignatures.isEmpty
            || !suspectDisabledBaselineSigningIDs.isEmpty
    }

    static func == (lhs: PendingSignatureIssue, rhs: PendingSignatureIssue) -> Bool {
        lhs.id == rhs.id
    }
}

private func decodedRows<Row: Decodable>(_ data: NSData?) throws(DecodingError) -> [Row] {
    guard let data else { return [] }
    do {
        return try JSONDecoder().decode([Row].self, from: data as Data)
    } catch let error as DecodingError {
        throw error
    } catch {
        preconditionFailure("JSONDecoder.decode threw a non-DecodingError: \(error)")
    }
}
