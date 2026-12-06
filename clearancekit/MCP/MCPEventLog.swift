//
//  MCPEventLog.swift
//  clearancekit
//
//  Formats file access events, one entry per event, into the bounded text that list_event_log returns.
//

import Foundation

func mcpEventLog(of events: [FolderOpenEvent], limit: Int) -> String {
    let shown = events.sorted { $0.timestamp > $1.timestamp }.prefix(limit)
    var lines = ["Events: \(events.count) total, \(shown.count) shown, \(events.count - shown.count) left out by limit \(limit). Newest first:"]
    for event in shown {
        lines.append(contentsOf: entryLines(for: event))
    }
    return lines.joined(separator: "\n")
}

private let timestampStyle = Date.ISO8601FormatStyle(includingFractionalSeconds: true)

private enum EventLogStatus {
    case allowed
    case denied
    case quietlyDenied

    init(_ event: FolderOpenEvent) {
        if event.accessAllowed {
            self = .allowed
        } else {
            self = event.isQuietDeny ? .quietlyDenied : .denied
        }
    }

    var tag: String {
        switch self {
        case .allowed:       return "allowed"
        case .denied:        return "DENIED"
        case .quietlyDenied: return "DENIED, quiet"
        }
    }
}

private func entryLines(for event: FolderOpenEvent) -> [String] {
    var lines = [
        "\n[\(EventLogStatus(event).tag)] \(event.timestamp.formatted(timestampStyle)) \(event.operation) \(event.path)",
    ]
    if let secondaryPath = event.secondaryPath {
        lines.append("  Secondary path: \(secondaryPath)")
    }
    lines.append("  Event ID: \(event.eventID.uuidString)")
    lines.append("  Process: \(event.processPath) (pid \(event.processID), uid \(event.uid))")
    lines.append("  Signature: \(event.teamID):\(event.signingID)")
    if !event.decisionReason.isEmpty {
        lines.append("  Reason: \(event.decisionReason)")
    }
    if let matchedRuleID = event.matchedRuleID {
        lines.append("  Matched rule: \(matchedRuleID.uuidString)")
    }
    if let jailedRuleID = event.jailedRuleID {
        lines.append("  Jailed rule: \(jailedRuleID.uuidString)")
    }
    lines.append(contentsOf: responsibleProcessLines(for: event))
    lines.append(contentsOf: ancestorLines(for: event.ancestors))
    return lines
}

private func responsibleProcessLines(for event: FolderOpenEvent) -> [String] {
    guard let responsibleProcessPath = event.responsibleProcessPath else { return [] }
    let signature = "\(event.responsibleTeamID ?? ""):\(event.responsibleSigningID ?? "")"
    return ["  Responsible process: \(responsibleProcessPath) (\(signature))"]
}

private func ancestorLines(for ancestors: [AncestorInfo]) -> [String] {
    guard !ancestors.isEmpty else { return ["  Ancestors: none recorded"] }
    return ["  Ancestors, parent first:"] + ancestors.map {
        "    \($0.path) (\($0.teamID):\($0.signingID), uid \($0.uid), gid \($0.gid))"
    }
}
