//
//  MCPEventSummaryTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private let timestamp = Date(timeIntervalSince1970: 1_700_000_000)

private func event(signingID: String, path: String = "/Users/a/Secrets/file", operation: String = "open", allowed: Bool) -> FolderOpenEvent {
    FolderOpenEvent(
        operation: operation,
        path: path,
        timestamp: timestamp,
        processID: 100,
        processPath: "/usr/bin/\(signingID)",
        teamID: "TEAM1",
        signingID: signingID,
        accessAllowed: allowed,
        notificationPolicy: .notify
    )
}

@Suite("MCP list_events summary")
struct MCPEventSummaryTests {
    @Test("the header states the total, the shown count and the count left out")
    func headerStatesTruncation() {
        let events = [
            event(signingID: "com.example.one", allowed: false),
            event(signingID: "com.example.two", allowed: true),
            event(signingID: "com.example.three", allowed: true),
        ]

        let summary = mcpEventSummary(of: events, pathPrefix: nil, limit: 2)

        #expect(summary.hasPrefix("Unique processes: 3 total, 2 shown, 1 left out by limit 2. From 3 events:"))
    }

    @Test("the header states that nothing is left out when the limit is not reached")
    func headerStatesNothingLeftOut() {
        let summary = mcpEventSummary(of: [event(signingID: "com.example.one", allowed: true)], pathPrefix: nil, limit: 200)

        #expect(summary.hasPrefix("Unique processes: 1 total, 1 shown, 0 left out by limit 200. From 1 events:"))
    }

    @Test("denied processes come first")
    func deniedProcessesComeFirst() {
        let events = [
            event(signingID: "com.example.allowed", allowed: true),
            event(signingID: "com.example.denied", allowed: false),
        ]

        let summary = mcpEventSummary(of: events, pathPrefix: nil, limit: 1)

        #expect(summary.contains("[DENIED] TEAM1:com.example.denied"))
        #expect(!summary.contains("com.example.allowed"))
    }

    @Test("deny patterns past the cap are counted as left out")
    func denyPatternsPastCapAreCounted() {
        let operations = ["open", "rename", "unlink", "link", "create", "truncate", "clone"]
        let events = operations.map { event(signingID: "com.example.one", operation: $0, allowed: false) }

        let summary = mcpEventSummary(of: events, pathPrefix: nil, limit: 200)

        #expect(summary.components(separatedBy: "  Denied ×").count - 1 == 5)
        #expect(summary.contains("  2 more deny patterns left out (7 total)"))
    }

    @Test("no deny pattern line is added when every pattern is shown")
    func noLeftOutLineWhenAllPatternsShown() {
        let summary = mcpEventSummary(of: [event(signingID: "com.example.one", allowed: false)], pathPrefix: nil, limit: 200)

        #expect(!summary.contains("more deny patterns left out"))
    }
}
