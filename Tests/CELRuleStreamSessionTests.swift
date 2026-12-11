//
//  CELRuleStreamSessionTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CELRuleStreamSession")
@MainActor
struct CELRuleStreamSessionTests {

    private final class FakeStreamSender {
        var beginCount = 0
    }

    private let sender = FakeStreamSender()

    private func makeSession() -> CELRuleStreamSession {
        let sender = sender
        return CELRuleStreamSession(sendBegin: { sender.beginCount += 1 })
    }

    @Test("the stream session sends begin once after the same build is reported")
    func sendsBeginOnceAfterSameBuild() {
        let session = makeSession()

        session.serviceBuildReported(.sameBuild)
        session.serviceBuildReported(.sameBuild)

        #expect(sender.beginCount == 1)
    }

    @Test("the stream session sends nothing for a different or unknown build")
    func sendsNothingForDifferentOrUnknownBuild() {
        let session = makeSession()

        session.serviceBuildReported(.differentBuild)
        session.serviceBuildReported(.unknown)

        #expect(sender.beginCount == 0)
    }

    @Test("a new connection allows one new begin")
    func newConnectionAllowsOneNewBegin() {
        let session = makeSession()
        session.serviceBuildReported(.sameBuild)

        session.connectionStarted()
        session.serviceBuildReported(.sameBuild)
        session.serviceBuildReported(.sameBuild)

        #expect(sender.beginCount == 2)
    }

    @Test("a failed begin lets the next same build report subscribe again")
    func failedBeginAllowsNewBegin() {
        let session = makeSession()
        session.serviceBuildReported(.sameBuild)

        session.beginFailed()
        session.serviceBuildReported(.sameBuild)

        #expect(sender.beginCount == 2)
    }

    @Test("a not-configured state keeps the list waiting for the first state")
    func notConfiguredStateKeepsWaiting() {
        #expect(CELRuleListAvailability(readiness: .serviceNotConfigured) == .unavailable(.awaitingFirstState))
    }

    @Test("a configured state marks the list as received")
    func configuredStateIsReceived() {
        #expect(CELRuleListAvailability(readiness: .configured) == .received)
    }

    @Test("a new connection sends nothing until the build is reported")
    func newConnectionWaitsForBuild() {
        let session = makeSession()
        session.serviceBuildReported(.sameBuild)

        session.connectionStarted()

        #expect(sender.beginCount == 1)
    }
}

@Suite("CELRuleListStateGate")
struct CELRuleListStateGateTests {

    @Test("the reply to the current begin applies")
    func currentReplyApplies() {
        var gate = CELRuleListStateGate()
        let generation = gate.beginRequested()

        #expect(gate.receiveReply(generation: generation) == .apply)
    }

    @Test("a reply from an older connection is ignored")
    func replyFromOlderConnectionIsIgnored() {
        var gate = CELRuleListStateGate()
        let staleGeneration = gate.beginRequested()

        gate.connectionReset()
        _ = gate.beginRequested()

        #expect(gate.receiveReply(generation: staleGeneration) == .ignoreStale)
    }

    @Test("a reply after a push is ignored because the push is newer")
    func replyAfterPushIsIgnored() {
        var gate = CELRuleListStateGate()
        let generation = gate.beginRequested()

        #expect(gate.receivePush() == .apply)
        #expect(gate.receiveReply(generation: generation) == .ignoreStale)
    }

    @Test("a push before any begin on this connection is ignored")
    func pushBeforeBeginIsIgnored() {
        var gate = CELRuleListStateGate()
        _ = gate.beginRequested()

        gate.connectionReset()

        #expect(gate.receivePush() == .ignoreStale)
    }

    @Test("a push after the reply applies")
    func pushAfterReplyApplies() {
        var gate = CELRuleListStateGate()
        let generation = gate.beginRequested()
        _ = gate.receiveReply(generation: generation)

        #expect(gate.receivePush() == .apply)
    }
}
