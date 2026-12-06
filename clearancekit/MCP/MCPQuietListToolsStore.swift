//
//  MCPQuietListToolsStore.swift
//  clearancekit
//
//  Holds the MCP quiet list tools setting that opfilter pushes, and sends the
//  user's changes from Setup to opfilter.
//

import Foundation
import Combine

@MainActor
final class MCPQuietListToolsStore: ObservableObject {
    /// `nil` until opfilter pushes the setting after a connect.
    @Published private(set) var access: MCPQuietListToolsAccess?

    private let service: MCPQuietListToolsServiceProtocol
    private let authenticate: Authenticate

    init(service: MCPQuietListToolsServiceProtocol, authenticate: @escaping Authenticate) {
        self.service = service
        self.authenticate = authenticate
    }

    func receivedAccess(_ access: MCPQuietListToolsAccess) {
        self.access = access
    }

    func setAccess(_ access: MCPQuietListToolsAccess) async throws {
        try await authenticate(authenticationReason(for: access))
        try await service.setMCPQuietListToolsAccess(access)
    }

    private func authenticationReason(for access: MCPQuietListToolsAccess) -> String {
        switch access {
        case .enabled: return "Let MCP agents change the quiet list"
        case .disabled: return "Stop MCP agents changing the quiet list"
        }
    }
}
