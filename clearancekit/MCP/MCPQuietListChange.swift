//
//  MCPQuietListChange.swift
//  clearancekit
//
//  Builds the quiet list entry that an MCP add_quiet_entry or remove_quiet_entry call asks for.
//
//  MCP-only constraints, where MCP behaviour differs from the GUI
//  (each one is tested in MCPQuietListChangeTests or MCPArgumentsTests):
//  - A signature that contains a wildcard is refused.
//  - A request must name exactly one target: signature or process_path.
//  - process_path must be an absolute path.
//  - A process that an existing entry already quiets is refused.
//  - remove_quiet_entry removes only user entries.
//  - An empty team ID in a signature becomes the Apple team ID.
//

import Foundation

private enum MCPQuietTarget {
    case signature(ProcessSignature)
    case processPath(String)
}

func mcpQuietEntryToAdd(_ arguments: MCPArguments, existingEntries: [QuietListEntry]) throws -> QuietListEntry {
    try quietListEntryForMCPAdd(
        signature: try arguments.optionalSignature(.signature),
        processPath: try arguments.optionalString(.processPath),
        existingEntries: existingEntries
    )
}

func mcpQuietEntryToRemove(_ arguments: MCPArguments, userEntries: [QuietListEntry]) throws -> QuietListEntry {
    let id = try arguments.requiredUUID(.id)
    guard let entry = userEntries.first(where: { $0.id == id }) else {
        throw MCPToolFailure.userQuietEntryNotFound(id)
    }
    return entry
}

func quietListEntryForMCPAdd(
    signature: ProcessSignature?,
    processPath: String?,
    existingEntries: [QuietListEntry]
) throws -> QuietListEntry {
    let entry = try quietListEntry(for: quietTarget(signature: signature, processPath: processPath))
    if let existingEntry = existingEntries.first(where: { $0.matchCriteria == entry.matchCriteria }) {
        throw MCPToolFailure.processAlreadyQuieted(existingEntry)
    }
    return entry
}

private func quietTarget(signature: ProcessSignature?, processPath: String?) throws -> MCPQuietTarget {
    switch (signature, processPath) {
    case (nil, nil):
        throw MCPToolFailure.quietEntryWithoutTarget
    case (.some, .some):
        throw MCPToolFailure.quietEntryWithBothTargets
    case (.some(let signature), nil):
        return .signature(signature)
    case (nil, .some(let processPath)):
        return .processPath(processPath)
    }
}

private func quietListEntry(for target: MCPQuietTarget) throws -> QuietListEntry {
    switch target {
    case .signature(let signature):
        guard !signature.containsWildcard else { throw MCPToolFailure.wildcardQuietSignature(signature) }
        return .quieting(processPath: "", signingID: signature.signingID, teamID: signature.teamID)
    case .processPath(let processPath):
        guard processPath.hasPrefix("/") else { throw MCPToolFailure.relativeQuietProcessPath(processPath) }
        return .quieting(processPath: processPath, signingID: "", teamID: "")
    }
}
