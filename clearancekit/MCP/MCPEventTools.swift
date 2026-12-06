//
//  MCPEventTools.swift
//  clearancekit
//
//  The MCP tool that reads the events buffer: list_events.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runEventTool(_ tool: MCPEventToolName, arguments: MCPArguments) throws -> JSONValue {
        switch tool {
        case .listEvents: return try listEvents(arguments)
        }
    }

    func eventToolDefinition(for tool: MCPEventToolName) -> JSONValue {
        switch tool {
        case .listEvents:
            return MCPToolDefinition.json(
                name: .events(.listEvents),
                description: "List recent file access events observed by ClearanceKit, grouped by unique process. Denied events appear first — these signing IDs need to be added to the rule. For each denied process, distinct deny patterns are shown with operation type, primary path, secondary path (for rename/link/copyfile/exchangedata/clone), and decision reason — the secondary path is essential for diagnosing dual-path denies. Supports * wildcard in path_prefix (e.g. /Users/*/Library/Mail).",
                parameters: [
                    "path_prefix": (type: "string",  description: "Path prefix filter, supports * wildcard", required: false),
                    "limit":       (type: "integer", description: "Max unique processes to return (default 200, maximum 1000)", required: false)
                ]
            )
        }
    }

    // MARK: - list_events

    @MainActor
    private func listEvents(_ arguments: MCPArguments) throws -> JSONValue {
        let pathPrefix = try arguments.optionalString(.pathPrefix)
        let limit: Int
        switch MCPListLimit.resolve(requested: try arguments.optionalInt(.limit)) {
        case .valid(let resolved):
            limit = resolved
        case .outOfRange(let requested):
            throw MCPToolFailure.limitOutOfRange(requested: requested)
        }

        let allEvents = xpcClient.events
        let events: [FolderOpenEvent]
        if let prefix = pathPrefix {
            events = allEvents.filter { matchesPathPattern($0.path, pattern: prefix) }
        } else {
            events = allEvents
        }

        if events.isEmpty {
            let note = pathPrefix.map { " matching \"\($0)\"" } ?? ""
            return MCPToolResult.text("No events found\(note). Total events in buffer: \(allEvents.count)")
        }

        return MCPToolResult.text(mcpEventSummary(of: events, pathPrefix: pathPrefix, limit: limit))
    }

    private func matchesPathPattern(_ path: String, pattern: String) -> Bool {
        guard pattern.contains("*") else { return path.hasPrefix(pattern) }
        let escaped = NSRegularExpression.escapedPattern(for: pattern)
            .replacingOccurrences(of: "\\*", with: "[^/]+")
        guard let regex = try? NSRegularExpression(pattern: "^\(escaped)(/.*)?$") else {
            return path.hasPrefix(pattern)
        }
        return regex.firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil
    }
}
