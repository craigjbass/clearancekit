//
//  MCPQuietListToolsChangeOutcome.swift
//  clearancekit
//
//  The reply that opfilter sends for a change to the MCP quiet list tools
//  setting.
//

import Foundation

enum MCPQuietListToolsChangeOutcome: String, Codable, Equatable, Sendable {
    case applied
    case serviceNotConfigured
    case malformedRequest
}
