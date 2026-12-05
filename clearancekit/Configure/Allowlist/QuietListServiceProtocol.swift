//
//  QuietListServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter writes that `QuietListStore` sends. Each method returns when
/// opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol QuietListServiceProtocol: AnyObject {
    func addQuietListEntry(_ entry: QuietListEntry) async throws
    func removeQuietListEntry(entryID: UUID) async throws
}
