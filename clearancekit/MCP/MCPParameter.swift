//
//  MCPParameter.swift
//  clearancekit
//
//  The argument names that the MCP tools read.
//

enum MCPParameter: String {
    case pathPrefix = "path_prefix"
    case limit
    case id
    case rule
    case acknowledgeAllowRisk = "acknowledge_allow_risk"
    case signature
    case processPath = "process_path"
}

enum MCPParameterType: String {
    case string
    case integer
    case boolean
    case array
}
