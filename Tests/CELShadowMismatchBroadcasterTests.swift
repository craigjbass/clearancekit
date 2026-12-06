//
//  CELShadowMismatchBroadcasterTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("CELShadowMismatchBroadcaster")
struct CELShadowMismatchBroadcasterTests {

    private final class FakeDeliveryRecorder: @unchecked Sendable {
        private let mismatchDeliveries = OSAllocatedUnfairLock(initialState: [(connection: ObjectIdentifier, path: String)]())
        private let failureDeliveries = OSAllocatedUnfairLock(initialState: [(connection: ObjectIdentifier, rulePaths: [String])]())

        func deliverMismatch(_ connection: NSXPCConnection, _ mismatch: CELShadowMismatch) {
            mismatchDeliveries.withLock { $0.append((ObjectIdentifier(connection), mismatch.path)) }
        }

        func deliverCompileFailures(_ connection: NSXPCConnection, _ failures: [CELShadowCompileFailure]) {
            failureDeliveries.withLock { $0.append((ObjectIdentifier(connection), failures.map(\.rulePath))) }
        }

        func mismatchPaths(deliveredTo connection: NSXPCConnection) -> [String] {
            mismatchDeliveries.withLock { $0.filter { $0.connection == ObjectIdentifier(connection) }.map(\.path) }
        }

        func failureRulePaths(deliveredTo connection: NSXPCConnection) -> [[String]] {
            failureDeliveries.withLock { $0.filter { $0.connection == ObjectIdentifier(connection) }.map(\.rulePaths) }
        }
    }

    private func makeBroadcaster(
        recorder: FakeDeliveryRecorder,
        mismatches: [CELShadowMismatch] = [],
        compileFailures: [CELShadowCompileFailure] = []
    ) -> CELShadowMismatchBroadcaster {
        CELShadowMismatchBroadcaster(
            mismatchSnapshot: { mismatches },
            compileFailureSnapshot: { compileFailures },
            deliverMismatch: recorder.deliverMismatch,
            deliverCompileFailures: recorder.deliverCompileFailures
        )
    }

    @Test("a mismatch goes only to subscribed clients")
    func mismatchGoesOnlyToSubscribedClients() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let subscriber = NSXPCConnection()
        let bystander = NSXPCConnection()
        broadcaster.addClient(subscriber)
        broadcaster.addClient(bystander)
        _ = broadcaster.beginStream(for: subscriber)

        broadcaster.broadcast(makeMismatch(path: "/a"))

        #expect(recorder.mismatchPaths(deliveredTo: subscriber) == ["/a"])
        #expect(recorder.mismatchPaths(deliveredTo: bystander).isEmpty)
    }

    @Test("compile failures go only to subscribed clients")
    func compileFailuresGoOnlyToSubscribedClients() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let subscriber = NSXPCConnection()
        let bystander = NSXPCConnection()
        broadcaster.addClient(subscriber)
        broadcaster.addClient(bystander)
        _ = broadcaster.beginStream(for: subscriber)

        broadcaster.broadcast(compileFailures: [makeCompileFailure(rulePath: "/r")])

        #expect(recorder.failureRulePaths(deliveredTo: subscriber) == [["/r"]])
        #expect(recorder.failureRulePaths(deliveredTo: bystander).isEmpty)
    }

    @Test("a client that ended the stream gets no more mismatches")
    func endedStreamGetsNothing() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)
        _ = broadcaster.beginStream(for: connection)

        broadcaster.endStream(for: connection)
        broadcaster.broadcast(makeMismatch(path: "/a"))
        broadcaster.broadcast(compileFailures: [makeCompileFailure(rulePath: "/r")])

        #expect(recorder.mismatchPaths(deliveredTo: connection).isEmpty)
        #expect(recorder.failureRulePaths(deliveredTo: connection).isEmpty)
    }

    @Test("a removed client gets no more mismatches")
    func removedClientGetsNothing() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)
        _ = broadcaster.beginStream(for: connection)

        broadcaster.removeClient(connection)
        broadcaster.broadcast(makeMismatch(path: "/a"))

        #expect(recorder.mismatchPaths(deliveredTo: connection).isEmpty)
    }

    @Test("a client that reconnects must begin the stream again")
    func removedClientMustResubscribe() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)
        _ = broadcaster.beginStream(for: connection)
        broadcaster.removeClient(connection)

        broadcaster.addClient(connection)
        broadcaster.broadcast(makeMismatch(path: "/a"))

        #expect(recorder.mismatchPaths(deliveredTo: connection).isEmpty)
    }

    @Test("begin replays the buffered mismatches oldest first and the compile failures")
    func beginReplaysState() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(
            recorder: recorder,
            mismatches: [makeMismatch(path: "/old"), makeMismatch(path: "/new")],
            compileFailures: [makeCompileFailure(rulePath: "/r")]
        )
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)

        let state = broadcaster.beginStream(for: connection)

        #expect(state.mismatches.map(\.path) == ["/old", "/new"])
        #expect(state.compileFailures.map(\.rulePath) == ["/r"])
        #expect(recorder.mismatchPaths(deliveredTo: connection).isEmpty)
    }

    @Test("a stream state survives a secure-coding round trip")
    func streamStateRoundTrips() throws {
        let original = CELShadowStreamState(
            mismatches: [makeMismatch(path: "/old"), makeMismatch(path: "/new")],
            compileFailures: [makeCompileFailure(rulePath: "/r")]
        )

        let archive = try NSKeyedArchiver.archivedData(withRootObject: original, requiringSecureCoding: true)
        let decoded = try #require(
            try NSKeyedUnarchiver.unarchivedObject(ofClasses: CELShadowXPCClasses.streamState.compactMap { $0 as? AnyClass }, from: archive) as? CELShadowStreamState
        )

        #expect(decoded.mismatches.map(\.path) == ["/old", "/new"])
        #expect(decoded.compileFailures.map(\.rulePath) == ["/r"])
    }

    private func makeCompileFailure(rulePath: String) -> CELShadowCompileFailure {
        CELShadowCompileFailure(ruleID: UUID(), rulePath: rulePath, stage: .typeCheck, errorText: "bad")
    }

    private func makeMismatch(path: String) -> CELShadowMismatch {
        CELShadowMismatch(
            timestamp: Date(timeIntervalSince1970: 0),
            correlationID: UUID(),
            ruleID: UUID(),
            rulePathPattern: "/**",
            ruleSource: "user",
            currentDecisionKind: .allowed,
            celDecisionKind: .denied,
            celError: nil,
            operation: "open",
            accessKind: "read",
            path: path,
            secondaryPath: nil,
            processPath: "/bin/cat",
            processSignature: "",
            responsibleProcessPath: "unknown",
            responsibleProcessSignature: "unknown",
            celAppliesSource: nil,
            celEvaluationSource: "DENY"
        )
    }
}
