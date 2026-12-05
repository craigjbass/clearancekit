//
//  MCPEventSummary.swift
//  clearancekit
//
//  Groups file access events by process into the bounded text that list_events returns.
//

import Foundation

let maxDenyPatternsPerProcess = 5

func mcpEventSummary(of events: [FolderOpenEvent], pathPrefix: String?, limit: Int) -> String {
    let processes = processSummaries(of: events)
    let shown = processes.prefix(limit)
    var lines = ["Unique processes: \(processes.count) total, \(shown.count) shown, \(processes.count - shown.count) left out by limit \(limit). From \(events.count) events:"]
    for process in shown {
        lines.append(contentsOf: process.lines(showingExamplePath: pathPrefix == nil))
    }
    return lines.joined(separator: "\n")
}

private struct DenyPattern {
    let key: String
    let operation: String
    let path: String
    let secondaryPath: String?
    let reason: String
    var count: Int
}

private struct ProcessSummary {
    let key: String
    let signingID: String
    let teamID: String
    let processPath: String
    let examplePath: String
    var denied: Int
    var allowed: Int
    var denyPatterns: [String: DenyPattern]

    func lines(showingExamplePath: Bool) -> [String] {
        let status = denied > 0 ? "DENIED" : "allowed"
        var lines = [
            "\n[\(status)] \(teamID):\(signingID)",
            "  Process: \(processPath)",
            "  Events: \(denied) denied, \(allowed) allowed",
        ]
        if showingExamplePath { lines.append("  Example path: \(examplePath)") }

        let sortedPatterns = denyPatterns.values.sorted { ($1.count, $0.key) < ($0.count, $1.key) }
        for pattern in sortedPatterns.prefix(maxDenyPatternsPerProcess) {
            lines.append("  Denied ×\(pattern.count): \(pattern.operation) \(pattern.path)")
            if let secondary = pattern.secondaryPath {
                lines.append("    -> \(secondary)")
            }
            if !pattern.reason.isEmpty {
                lines.append("    reason: \(pattern.reason)")
            }
        }
        let leftOut = sortedPatterns.count - maxDenyPatternsPerProcess
        if leftOut > 0 {
            lines.append("  \(leftOut) more deny patterns left out (\(sortedPatterns.count) total)")
        }
        return lines
    }
}

private func processSummaries(of events: [FolderOpenEvent]) -> [ProcessSummary] {
    var summaries: [String: ProcessSummary] = [:]
    for event in events {
        let key = "\(event.teamID):\(event.signingID)"
        var summary = summaries[key] ?? ProcessSummary(
            key: key,
            signingID: event.signingID,
            teamID: event.teamID,
            processPath: event.processPath,
            examplePath: event.path,
            denied: 0,
            allowed: 0,
            denyPatterns: [:]
        )
        record(event, in: &summary)
        summaries[key] = summary
    }
    return summaries.values.sorted { ($1.denied, $0.key) < ($0.denied, $1.key) }
}

private func record(_ event: FolderOpenEvent, in summary: inout ProcessSummary) {
    guard !event.accessAllowed else {
        summary.allowed += 1
        return
    }
    summary.denied += 1
    let pathShape = event.secondaryPath == nil ? "single" : "dual"
    let patternKey = "\(event.operation)|\(pathShape)|\(event.decisionReason)"
    var pattern = summary.denyPatterns[patternKey] ?? DenyPattern(
        key: patternKey,
        operation: event.operation,
        path: event.path,
        secondaryPath: event.secondaryPath,
        reason: event.decisionReason,
        count: 0
    )
    pattern.count += 1
    summary.denyPatterns[patternKey] = pattern
}
