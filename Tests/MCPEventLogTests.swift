//
//  MCPEventLogTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private let baseTimestamp = Date(timeIntervalSince1970: 1_700_000_000)

private func minimalEvent(path: String = "/Users/a/Secrets/file", secondsAfterBase: TimeInterval = 0) -> FolderOpenEvent {
    FolderOpenEvent(
        path: path,
        timestamp: baseTimestamp.addingTimeInterval(secondsAfterBase),
        processID: 100,
        processPath: "/usr/bin/tool",
        teamID: "TEAM1",
        signingID: "com.example.tool",
        uid: 501,
        accessAllowed: true,
        notificationPolicy: .notify,
        eventID: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    )
}

@Suite("MCP list_event_log")
struct MCPEventLogTests {
    @Test("the header states the total, the shown count and the count left out")
    func headerStatesTruncation() {
        let events = (0..<1_001).map { minimalEvent(secondsAfterBase: TimeInterval($0)) }

        let log = mcpEventLog(of: events, limit: 1_000)

        #expect(log.hasPrefix("Events: 1001 total, 1000 shown, 1 left out by limit 1000. Newest first:\n"))
        #expect(log.components(separatedBy: "\n[allowed] ").count - 1 == 1_000)
    }

    @Test("the newest event comes first and the limit leaves out the oldest")
    func newestEventComesFirst() {
        let events = [
            minimalEvent(path: "/old", secondsAfterBase: 0),
            minimalEvent(path: "/new", secondsAfterBase: 2),
            minimalEvent(path: "/middle", secondsAfterBase: 1),
        ]

        let log = mcpEventLog(of: events, limit: 2)

        let headings = log.components(separatedBy: "\n").filter { $0.hasPrefix("[") }
        #expect(headings == [
            "[allowed] 2023-11-14T22:13:22.000Z open /new",
            "[allowed] 2023-11-14T22:13:21.000Z open /middle",
        ])
    }

    @Test("an entry shows every field that the event carries")
    func entryShowsEveryField() {
        let event = FolderOpenEvent(
            operation: "rename",
            path: "/Users/a/Secrets/file",
            secondaryPath: "/tmp/file",
            timestamp: baseTimestamp,
            processID: 4242,
            processPath: "/usr/bin/mv",
            teamID: "",
            signingID: "com.apple.mv",
            uid: 501,
            accessAllowed: false,
            decisionReason: "not in allowed signatures",
            ancestors: [
                AncestorInfo(path: "/bin/zsh", teamID: "", signingID: "com.apple.zsh", uid: 501, gid: 20),
                AncestorInfo(path: "/sbin/launchd", teamID: "", signingID: "com.apple.xpc.launchd", uid: 0, gid: 0),
            ],
            matchedRuleID: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
            jailedRuleID: UUID(uuidString: "22222222-2222-2222-2222-222222222222")!,
            responsibleProcessPath: "/Applications/Terminal.app/Contents/MacOS/Terminal",
            responsibleSigningID: "com.apple.Terminal",
            responsibleTeamID: "",
            notificationPolicy: .quiet,
            eventID: UUID(uuidString: "33333333-3333-3333-3333-333333333333")!
        )

        let log = mcpEventLog(of: [event], limit: 200)

        #expect(log == """
        Events: 1 total, 1 shown, 0 left out by limit 200. Newest first:

        [DENIED, quiet] 2023-11-14T22:13:20.000Z rename /Users/a/Secrets/file
          Secondary path: /tmp/file
          Event ID: 33333333-3333-3333-3333-333333333333
          Process: /usr/bin/mv (pid 4242, uid 501)
          Signature: :com.apple.mv
          Reason: not in allowed signatures
          Matched rule: 11111111-1111-1111-1111-111111111111
          Jailed rule: 22222222-2222-2222-2222-222222222222
          Responsible process: /Applications/Terminal.app/Contents/MacOS/Terminal (:com.apple.Terminal)
          Ancestors, parent first:
            /bin/zsh (:com.apple.zsh, uid 501, gid 20)
            /sbin/launchd (:com.apple.xpc.launchd, uid 0, gid 0)
        """)
    }

    @Test("an entry leaves out the fields that the event does not carry")
    func entryLeavesOutAbsentFields() {
        let log = mcpEventLog(of: [minimalEvent()], limit: 200)

        #expect(log == """
        Events: 1 total, 1 shown, 0 left out by limit 200. Newest first:

        [allowed] 2023-11-14T22:13:20.000Z open /Users/a/Secrets/file
          Event ID: 00000000-0000-0000-0000-000000000001
          Process: /usr/bin/tool (pid 100, uid 501)
          Signature: TEAM1:com.example.tool
          Ancestors: none recorded
        """)
    }

    @Test("a deny that notifies has no quiet tag")
    func notifyingDenyHasNoQuietTag() {
        let event = FolderOpenEvent(
            path: "/Users/a/Secrets/file",
            timestamp: baseTimestamp,
            processID: 100,
            processPath: "/usr/bin/tool",
            accessAllowed: false,
            notificationPolicy: .notify
        )

        let log = mcpEventLog(of: [event], limit: 200)

        #expect(log.contains("\n[DENIED] 2023-11-14T22:13:20.000Z open /Users/a/Secrets/file\n"))
    }
}
