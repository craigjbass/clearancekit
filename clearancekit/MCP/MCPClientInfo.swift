//
//  MCPClientInfo.swift
//  clearancekit
//
//  Reads the client name and version that the MCP specification requires in `initialize`.
//

enum MCPClientInfoResolution: Equatable {
    case client(MCPClientInfo)
    case missing(MCPClientInfoField)
}

enum MCPClientInfoField: String {
    case name
    case version
}

struct MCPClientInfo: Equatable {
    let name: String
    let version: String

    static func resolve(params: JSONValue?) -> MCPClientInfoResolution {
        let clientInfo = params?["clientInfo"]
        guard let name = clientInfo?["name"]?.stringValue, !name.isEmpty else { return .missing(.name) }
        guard let version = clientInfo?["version"]?.stringValue else { return .missing(.version) }
        return .client(MCPClientInfo(name: name, version: version))
    }
}
