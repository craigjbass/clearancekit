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
    case protectedPathPrefix = "protected_path_prefix"
    case allowedSignatures = "allowed_signatures"
    case enforceOnWriteOnly = "enforce_on_write_only"
    case doubleStarParentMatching = "double_star_parent_matching"
    case responsibleProcessChecks = "responsible_process_checks"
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
