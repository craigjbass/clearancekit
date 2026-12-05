//
//  PostRespondHandlerTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private final class EventCapture: @unchecked Sendable {
    var events: [FolderOpenEvent] = []
}

private final class FakeAuditLogger: AuditLogging, @unchecked Sendable {
    struct Entry: Equatable {
        let path: String
        let allowed: Bool
        let operationID: UUID
        let sensitiveFields: AuditLogSensitiveFields
    }
    var entries: [Entry] = []

    func log(_ decision: PolicyDecision, for fileEvent: FileAuthEvent, ancestors: [AncestorInfo], dwellNanoseconds: UInt64, operationID: UUID, sensitiveFields: AuditLogSensitiveFields) {
        entries.append(Entry(path: fileEvent.path, allowed: decision.isAllowed, operationID: operationID, sensitiveFields: sensitiveFields))
    }
}

private final class FakeTTYNotifier: TTYDenialNotifying, @unchecked Sendable {
    struct Denial: Equatable {
        let path: String
        let ttyPath: String?
    }
    var denials: [Denial] = []

    func writeDenial(path: String, ttyPath: String?) {
        denials.append(Denial(path: path, ttyPath: ttyPath))
    }
}

private let fixedTime = Date(timeIntervalSince1970: 1_700_000_000)

private func deniedDecision() -> PolicyDecision {
    .denied(ruleID: UUID(), ruleName: "/protected", ruleSource: .user, allowedCriteria: "", checkedProcess: .itself)
}

private func makeFileEvent(signingID: String, teamID: String, correlationID: UUID = UUID(), ttyPath: String? = nil) -> FileAuthEvent {
    FileAuthEvent(
        correlationID: correlationID,
        operation: .open,
        accessKind: .read,
        path: "/protected/file",
        secondaryPath: nil,
        movedEntryKind: .noDirectory,
        processIdentity: ProcessIdentity(pid: 100, pidVersion: 1),
        responsibleIdentity: ProcessIdentity(pid: 100, pidVersion: 1),
        processID: 100,
        parentPID: 1,
        parentPIDVersion: 0,
        processPath: "/usr/libexec/process",
        teamID: teamID,
        signingID: signingID,
        uid: 501,
        gid: 20,
        ttyPath: ttyPath,
        deadline: 0,
        respond: { _, _ in }
    )
}

private func publishedEvent(
    signingID: String,
    teamID: String,
    decision: PolicyDecision,
    quietList: [QuietListEntry] = baselineQuietList
) -> FolderOpenEvent? {
    let queue = DispatchQueue(label: "test.post-respond")
    let capture = EventCapture()
    let handler = PostRespondHandler(
        quietListProvider: { quietList },
        auditLogger: FakeAuditLogger(),
        auditLogSensitiveFieldsProvider: { .redacted },
        auditLogAllowDecisionsProvider: { .omitted },
        ttyNotifier: FakeTTYNotifier(),
        currentTime: { fixedTime },
        onEvent: { capture.events.append($0) },
        postRespondQueue: queue
    )

    handler.postRespond(fileEvent: makeFileEvent(signingID: signingID, teamID: teamID), decision: decision, ancestors: [], dwellNanoseconds: 0)
    queue.sync {}

    return capture.events.first
}

@Suite("PostRespondHandler notification policy")
struct PostRespondHandlerTests {
    @Test("denied event from a baseline Spotlight indexer is quiet")
    func deniedIndexerEventIsQuiet() {
        let event = publishedEvent(signingID: "com.apple.mdworker_shared", teamID: appleTeamID, decision: deniedDecision())

        #expect(event?.notificationPolicy == .quiet)
    }

    @Test("denied event from another process notifies")
    func deniedOtherProcessEventNotifies() {
        let event = publishedEvent(signingID: "com.example.shell", teamID: "TEAM123", decision: deniedDecision())

        #expect(event?.notificationPolicy == .notify)
    }

    @Test("allowed event from a baseline Spotlight indexer notifies")
    func allowedIndexerEventNotifies() {
        let event = publishedEvent(signingID: "com.apple.mdworker_shared", teamID: appleTeamID, decision: .noRuleApplies)

        #expect(event?.notificationPolicy == .notify)
    }
}

private let safariFacts = ProcessFacts(
    processPath: "/Applications/Safari.app/Contents/MacOS/Safari",
    teamID: appleTeamID,
    signingID: "com.apple.Safari"
)

@Suite("PostRespondHandler responsible process")
struct PostRespondHandlerResponsibleProcessTests {
    @Test("decision that checked the responsible process sets the responsible fields")
    func responsibleDecisionSetsResponsibleFields() {
        let decision = PolicyDecision.denied(ruleID: UUID(), ruleName: "/protected", ruleSource: .user, allowedCriteria: "", checkedProcess: .responsible(safariFacts))

        let event = publishedEvent(signingID: "com.apple.WebKit.Networking", teamID: appleTeamID, decision: decision)

        #expect(event?.responsibleProcessPath == "/Applications/Safari.app/Contents/MacOS/Safari")
        #expect(event?.responsibleSigningID == "com.apple.Safari")
        #expect(event?.responsibleTeamID == appleTeamID)
    }

    @Test("decision that checked the process itself leaves the responsible fields nil")
    func itselfDecisionLeavesResponsibleFieldsNil() {
        let event = publishedEvent(signingID: "com.example.shell", teamID: "TEAM123", decision: deniedDecision())

        #expect(event?.responsibleProcessPath == nil)
        #expect(event?.responsibleSigningID == nil)
        #expect(event?.responsibleTeamID == nil)
    }

    @Test("decision with an unknown responsible process leaves the responsible fields nil")
    func unknownResponsibleDecisionLeavesResponsibleFieldsNil() {
        let decision = PolicyDecision.denied(ruleID: UUID(), ruleName: "/protected", ruleSource: .user, allowedCriteria: "", checkedProcess: .unknownResponsible)

        let event = publishedEvent(signingID: "com.apple.WebKit.Networking", teamID: appleTeamID, decision: decision)

        #expect(event?.responsibleProcessPath == nil)
    }

    @Test("denied event is quiet when the quiet list names the responsible process")
    func deniedEventQuietForResponsibleProcess() {
        let decision = PolicyDecision.denied(ruleID: UUID(), ruleName: "/protected", ruleSource: .user, allowedCriteria: "", checkedProcess: .responsible(safariFacts))
        let quietSafari = QuietListEntry(id: UUID(), signingID: "com.apple.Safari", processPath: "", platformBinary: true, teamID: "")

        let event = publishedEvent(signingID: "com.apple.WebKit.Networking", teamID: appleTeamID, decision: decision, quietList: [quietSafari])

        #expect(event?.notificationPolicy == .quiet)
    }
}

@Suite("PostRespondHandler outputs")
struct PostRespondHandlerOutputTests {
    private struct Outputs {
        let auditLogger = FakeAuditLogger()
        let ttyNotifier = FakeTTYNotifier()
        let capture = EventCapture()
    }

    private func postRespond(_ decision: PolicyDecision, event: FileAuthEvent, allowDecisions: AuditLogAllowDecisions = .omitted) -> Outputs {
        let outputs = Outputs()
        let queue = DispatchQueue(label: "test.post-respond.outputs")
        let handler = PostRespondHandler(
            quietListProvider: { [] },
            auditLogger: outputs.auditLogger,
            auditLogSensitiveFieldsProvider: { .redacted },
            auditLogAllowDecisionsProvider: { allowDecisions },
            ttyNotifier: outputs.ttyNotifier,
            currentTime: { fixedTime },
            onEvent: { outputs.capture.events.append($0) },
            postRespondQueue: queue
        )
        handler.postRespond(fileEvent: event, decision: decision, ancestors: [], dwellNanoseconds: 0)
        queue.sync {}
        return outputs
    }

    @Test("a denied event writes one audit entry and one terminal denial")
    func deniedEventWritesAuditAndTerminal() {
        let correlationID = UUID()
        let event = makeFileEvent(signingID: "com.example.shell", teamID: "TEAM123", correlationID: correlationID, ttyPath: "/dev/ttys001")

        let outputs = postRespond(deniedDecision(), event: event)

        #expect(outputs.auditLogger.entries == [FakeAuditLogger.Entry(path: "/protected/file", allowed: false, operationID: correlationID, sensitiveFields: .redacted)])
        #expect(outputs.ttyNotifier.denials == [FakeTTYNotifier.Denial(path: "/protected/file", ttyPath: "/dev/ttys001")])
    }

    @Test("an allowed event writes no audit entry and no terminal denial when allow decisions are omitted")
    func allowedEventWritesNoAuditEntryByDefault() {
        let event = makeFileEvent(signingID: "com.example.shell", teamID: "TEAM123", ttyPath: "/dev/ttys001")

        let outputs = postRespond(.noRuleApplies, event: event, allowDecisions: .omitted)

        #expect(outputs.auditLogger.entries == [])
        #expect(outputs.ttyNotifier.denials == [])
        #expect(outputs.capture.events.map(\.accessAllowed) == [true])
    }

    @Test("an allowed event writes an audit entry when allow decisions are logged")
    func allowedEventWritesAuditEntryWhenLogged() {
        let correlationID = UUID()
        let event = makeFileEvent(signingID: "com.example.shell", teamID: "TEAM123", correlationID: correlationID, ttyPath: "/dev/ttys001")

        let outputs = postRespond(.noRuleApplies, event: event, allowDecisions: .logged)

        #expect(outputs.auditLogger.entries == [FakeAuditLogger.Entry(path: "/protected/file", allowed: true, operationID: correlationID, sensitiveFields: .redacted)])
        #expect(outputs.ttyNotifier.denials == [])
    }

    @Test("a denied event writes an audit entry when allow decisions are omitted")
    func deniedEventWritesAuditEntryWhenAllowDecisionsOmitted() {
        let correlationID = UUID()
        let event = makeFileEvent(signingID: "com.example.shell", teamID: "TEAM123", correlationID: correlationID)

        let outputs = postRespond(deniedDecision(), event: event, allowDecisions: .omitted)

        #expect(outputs.auditLogger.entries == [FakeAuditLogger.Entry(path: "/protected/file", allowed: false, operationID: correlationID, sensitiveFields: .redacted)])
    }

    @Test("the published event has the time from the injected clock")
    func publishedEventHasInjectedTime() {
        let outputs = postRespond(deniedDecision(), event: makeFileEvent(signingID: "com.example.shell", teamID: "TEAM123"))

        #expect(outputs.capture.events.map(\.timestamp) == [fixedTime])
    }
}
