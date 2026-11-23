//
//  MCPQuietListToolsAccess.swift
//  clearancekit
//
//  Whether the MCP server exposes the quiet list tools. The user sets it in
//  Setup; MCP cannot change it.
//

import Foundation

enum MCPQuietListToolsAccess: String, Codable, Equatable, Sendable {
    case disabled
    case enabled
}
