//
//  MCPQuietListToolsServiceProtocol.swift
//  clearancekit
//

import Foundation

/// The opfilter write that `MCPQuietListToolsStore` sends. The method returns
/// when opfilter confirms the write, and throws `PolicyServiceError` when the
/// write did not apply.
@MainActor
protocol MCPQuietListToolsServiceProtocol: AnyObject {
    func setMCPQuietListToolsAccess(_ access: MCPQuietListToolsAccess) async throws
}
