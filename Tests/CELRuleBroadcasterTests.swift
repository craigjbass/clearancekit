//
//  CELRuleBroadcasterTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("CELRuleBroadcaster")
struct CELRuleBroadcasterTests {

    private final class FakeDeliveryRecorder: @unchecked Sendable {
        private let deliveries = OSAllocatedUnfairLock(initialState: [(connection: ObjectIdentifier, celEngineDecides: Bool)]())

        func deliver(_ connection: NSXPCConnection, _ state: CELRuleListState) {
            deliveries.withLock { $0.append((ObjectIdentifier(connection), state.celEngineDecides)) }
        }

        func deliveryCount(to connection: NSXPCConnection) -> Int {
            deliveries.withLock { $0.filter { $0.connection == ObjectIdentifier(connection) }.count }
        }
    }

    private final class FakeStateSource: @unchecked Sendable {
        private static let emptyList = Data("[]".utf8)
        private let celEngineDecides = OSAllocatedUnfairLock(initialState: true)

        func setCELEngineDecides(_ enabled: Bool) {
            celEngineDecides.withLock { $0 = enabled }
        }

        func snapshot() -> CELRuleListState {
            let enabled = celEngineDecides.withLock { $0 }
            return CELRuleListState(
                userRulesData: Self.emptyList,
                managedRulesData: Self.emptyList,
                compileFailuresData: Self.emptyList,
                celEngineDecides: enabled,
                celEngineManagement: .userSetting,
                usesDeprecatedFAAPolicyKey: false,
                readiness: .configured
            )
        }
    }

    private func makeBroadcaster(recorder: FakeDeliveryRecorder, source: FakeStateSource = FakeStateSource()) -> CELRuleBroadcaster {
        CELRuleBroadcaster(stateSnapshot: source.snapshot, deliver: recorder.deliver)
    }

    @Test("the broadcaster sends state only to subscribed clients")
    func sendsOnlyToSubscribedClients() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let subscriber = NSXPCConnection()
        let bystander = NSXPCConnection()
        broadcaster.addClient(subscriber)
        broadcaster.addClient(bystander)
        _ = broadcaster.beginStream(for: subscriber)

        broadcaster.broadcastCurrentState()

        #expect(recorder.deliveryCount(to: subscriber) == 1)
        #expect(recorder.deliveryCount(to: bystander) == 0)
    }

    @Test("the broadcaster drops a client on removeClient")
    func dropsRemovedClient() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)
        _ = broadcaster.beginStream(for: connection)

        broadcaster.removeClient(connection)
        broadcaster.broadcastCurrentState()

        #expect(recorder.deliveryCount(to: connection) == 0)
    }

    @Test("a client that reconnects must begin the stream again")
    func reconnectedClientMustResubscribe() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)
        _ = broadcaster.beginStream(for: connection)
        broadcaster.removeClient(connection)

        broadcaster.addClient(connection)
        broadcaster.broadcastCurrentState()

        #expect(recorder.deliveryCount(to: connection) == 0)
    }

    @Test("beginStream returns the current state")
    func beginStreamReturnsCurrentState() {
        let recorder = FakeDeliveryRecorder()
        let source = FakeStateSource()
        let broadcaster = makeBroadcaster(recorder: recorder, source: source)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)
        source.setCELEngineDecides(false)

        let state = broadcaster.beginStream(for: connection)

        #expect(state.celEngineDecides == false)
        #expect(recorder.deliveryCount(to: connection) == 0)
    }

    @Test("a broadcast sends no state when no client is subscribed")
    func broadcastWithoutSubscribersReadsNoState() {
        let recorder = FakeDeliveryRecorder()
        let broadcaster = makeBroadcaster(recorder: recorder)
        let connection = NSXPCConnection()
        broadcaster.addClient(connection)

        broadcaster.broadcastCurrentState()

        #expect(recorder.deliveryCount(to: connection) == 0)
    }
}
