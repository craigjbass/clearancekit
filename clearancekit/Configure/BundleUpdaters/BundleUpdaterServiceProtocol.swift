//
//  BundleUpdaterServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter writes that `BundleUpdaterStore` sends. Each method returns when
/// opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol BundleUpdaterServiceProtocol: AnyObject {
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws
}
