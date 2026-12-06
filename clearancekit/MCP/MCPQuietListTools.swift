//
//  MCPQuietListTools.swift
//  clearancekit
//
//  The MCP tools that read and change the quiet list: list_quiet_entries,
//  add_quiet_entry and remove_quiet_entry. MCPToolAvailability decides
//  if the server lists and runs them.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runQuietListTool(_ tool: MCPQuietListToolName, arguments: MCPArguments) async throws -> JSONValue {
        switch tool {
        case .listQuietEntries: return listQuietEntries()
        case .addQuietEntry:    return try await addQuietEntry(arguments)
        case .removeQuietEntry: return try await removeQuietEntry(arguments)
        }
    }

    func quietListToolDefinition(for tool: MCPQuietListToolName) -> JSONValue {
        switch tool {
        case .listQuietEntries:
            return MCPToolDefinition.json(
                name: .quietList(.listQuietEntries),
                description: "List all quiet list entries: baseline (built-in), managed (MDM), and user entries. Denies from a quieted process are still enforced and logged, but do not show a notification.",
                parameters: [:]
            )
        case .addQuietEntry:
            return MCPToolDefinition.json(
                name: .quietList(.addQuietEntry),
                description: "Add a user quiet list entry. Requires Touch ID. Denies from a matching process are still enforced and logged, but do not show a notification. Pass signature or process_path, not both. Wildcard signatures are refused.",
                parameters: [
                    "signature":    (type: "string", description: "Signature as \"teamID:signingID\". Apple binaries: \"apple:com.apple.Foo\", which matches the signing ID on platform binaries only.", required: false),
                    "process_path": (type: "string", description: "Absolute path of the process executable. Use only for a process without a team ID.", required: false)
                ]
            )
        case .removeQuietEntry:
            return MCPToolDefinition.json(
                name: .quietList(.removeQuietEntry),
                description: "Remove a user quiet list entry by ID. Requires Touch ID.",
                parameters: [
                    "id": (type: "string", description: "UUID of the user quiet list entry to remove", required: true)
                ]
            )
        }
    }

    // MARK: - list_quiet_entries

    @MainActor
    private func listQuietEntries() -> JSONValue {
        let store = quietListStore
        var lines = ["=== Baseline Quiet Entries (\(store.baselineEntries.count)) ==="]
        lines.append(contentsOf: store.baselineEntries.map(formatQuietEntry))
        lines.append("\n=== Managed Quiet Entries (\(store.managedEntries.count)) ===")
        lines.append(contentsOf: store.managedEntries.map(formatQuietEntry))
        lines.append("\n=== User Quiet Entries (\(store.userEntries.count)) ===")
        lines.append(contentsOf: store.userEntries.map(formatQuietEntry))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - add_quiet_entry

    @MainActor
    private func addQuietEntry(_ arguments: MCPArguments) async throws -> JSONValue {
        let store = quietListStore
        let entry = try mcpQuietEntryToAdd(arguments, existingEntries: store.baselineEntries + store.managedEntries + store.userEntries)
        try await store.add(entry)
        return MCPToolResult.text("Quiet entry added:\n\(formatQuietEntry(entry))")
    }

    // MARK: - remove_quiet_entry

    @MainActor
    private func removeQuietEntry(_ arguments: MCPArguments) async throws -> JSONValue {
        let entry = try mcpQuietEntryToRemove(arguments, userEntries: quietListStore.userEntries)
        try await quietListStore.remove(entry)
        return MCPToolResult.text("Quiet entry removed:\n\(formatQuietEntry(entry))")
    }

    // MARK: - Quiet list helpers

    private func formatQuietEntry(_ entry: QuietListEntry) -> String {
        let match = entry.processPath.isEmpty ? "signing ID \(entry.signingID)" : "process path \(entry.processPath)"
        return "  [\(entry.id.uuidString)] \(match) (\(quietEntrySignerLabel(entry)))"
    }

    private func quietEntrySignerLabel(_ entry: QuietListEntry) -> String {
        if entry.platformBinary { return "platform binary" }
        if entry.teamID.isEmpty { return "any signer" }
        return "team \(entry.teamID)"
    }
}
