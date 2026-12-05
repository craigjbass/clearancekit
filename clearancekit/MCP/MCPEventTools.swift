//
//  MCPEventTools.swift
//  clearancekit
//
//  The MCP tools that read the events buffer: list_events and list_event_log.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runEventTool(_ tool: MCPEventToolName, arguments: MCPArguments) throws -> JSONValue {
        switch tool {
        case .listEvents:   return try listEvents(arguments)
        case .listEventLog: return try listEventLog(arguments)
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
        case .listEventLog:
            return MCPToolDefinition.json(
                name: .events(.listEventLog),
                description: "List recent file access events observed by ClearanceKit, one entry per event, newest first. Use list_events to find which signing IDs to allow; use this tool to see what happened for each event. Each entry shows the UTC time, allowed or denied (with a quiet tag for denies that do not notify), operation, path, secondary path, event ID, process path, pid, uid, signature as teamID:signingID (an empty team ID means the code signature has no team ID, as for Apple platform binaries), decision reason, matched rule ID, jailed rule ID, responsible process, and the ancestor chain, parent first. \"Ancestors: none recorded\" means ClearanceKit had no record of the parent process. Supports * wildcard in path_prefix (e.g. /Users/*/Library/Mail).",
                parameters: [
                    "path_prefix": (type: "string",  description: "Path prefix filter on the primary path, supports * wildcard", required: false),
                    "limit":       (type: "integer", description: "Max events to return (default 200, maximum 1000)", required: false)
                ]
            )
        }
    }

    // MARK: - list_events

    @MainActor
    private func listEvents(_ arguments: MCPArguments) throws -> JSONValue {
        let pathPrefix = try arguments.optionalString(.pathPrefix)
        let limit = try resolvedListLimit(arguments)
        let events = eventsMatching(pathPrefix: pathPrefix)
        guard !events.isEmpty else { return noEventsFound(pathPrefix: pathPrefix) }
        return MCPToolResult.text(mcpEventSummary(of: events, pathPrefix: pathPrefix, limit: limit))
    }

    // MARK: - list_event_log

    @MainActor
    private func listEventLog(_ arguments: MCPArguments) throws -> JSONValue {
        let pathPrefix = try arguments.optionalString(.pathPrefix)
        let limit = try resolvedListLimit(arguments)
        let events = eventsMatching(pathPrefix: pathPrefix)
        guard !events.isEmpty else { return noEventsFound(pathPrefix: pathPrefix) }
        return MCPToolResult.text(mcpEventLog(of: events, limit: limit))
    }

    // MARK: - Event helpers

    private func resolvedListLimit(_ arguments: MCPArguments) throws -> Int {
        switch MCPListLimit.resolve(requested: try arguments.optionalInt(.limit)) {
        case .valid(let resolved):
            return resolved
        case .outOfRange(let requested):
            throw MCPToolFailure.limitOutOfRange(requested: requested)
        }
    }

    @MainActor
    private func eventsMatching(pathPrefix: String?) -> [FolderOpenEvent] {
        guard let pathPrefix else { return xpcClient.events }
        return xpcClient.events.filter { matchesPathPattern($0.path, pattern: pathPrefix) }
    }

    @MainActor
    private func noEventsFound(pathPrefix: String?) -> JSONValue {
        let note = pathPrefix.map { " matching \"\($0)\"" } ?? ""
        return MCPToolResult.text("No events found\(note). Total events in buffer: \(xpcClient.events.count)")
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
