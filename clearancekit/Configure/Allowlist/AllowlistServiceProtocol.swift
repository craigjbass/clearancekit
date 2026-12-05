//
//  AllowlistServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter writes that `AllowlistStore` sends. Each method returns when
/// opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol AllowlistServiceProtocol: AnyObject {
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws
    func removeAllowlistEntry(entryID: UUID) async throws
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws
    func removeAncestorAllowlistEntry(entryID: UUID) async throws
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws
}
