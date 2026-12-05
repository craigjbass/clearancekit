//
//  MCPListLimit.swift
//  clearancekit
//
//  Validates the caller-supplied `limit` of an MCP list tool.
//

import Foundation

enum MCPListLimit: Equatable {
    case valid(Int)
    case outOfRange(Int)

    static let defaultLimit = 200
    static let allowedRange = 1...1_000

    static func resolve(requested: Int?) -> MCPListLimit {
        guard let requested else { return .valid(defaultLimit) }
        guard allowedRange.contains(requested) else { return .outOfRange(requested) }
        return .valid(requested)
    }
}
