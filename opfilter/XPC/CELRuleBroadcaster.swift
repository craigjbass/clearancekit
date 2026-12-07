//
//  CELRuleBroadcaster.swift
//  opfilter
//
//  Owns the subscription set for the CEL rule stream. opfilter cannot know the
//  build of the app, so it sends celRulesUpdated only to a client that called
//  beginCELRuleStream (ADR-A11). The subscription ends when the connection
//  closes.
//

import Foundation
import os

final class CELRuleBroadcaster: @unchecked Sendable {
    private struct State {
        var guiClients: [ObjectIdentifier: NSXPCConnection] = [:]
        var streamClients: Set<ObjectIdentifier> = []
    }

    private let storage = OSAllocatedUnfairLock(initialState: State())
    private let stateSnapshot: @Sendable () -> CELRuleListState
    private let deliver: @Sendable (NSXPCConnection, CELRuleListState) -> Void

    init(
        stateSnapshot: @escaping @Sendable () -> CELRuleListState,
        deliver: @escaping @Sendable (NSXPCConnection, CELRuleListState) -> Void = { connection, state in
            connection.clientProxy(for: "celRulesUpdated")?.celRulesUpdated(state)
        }
    ) {
        self.stateSnapshot = stateSnapshot
        self.deliver = deliver
    }

    func addClient(_ connection: NSXPCConnection) {
        storage.withLock { $0.guiClients[ObjectIdentifier(connection)] = connection }
    }

    func removeClient(_ connection: NSXPCConnection) {
        storage.withLock { state in
            let id = ObjectIdentifier(connection)
            state.guiClients.removeValue(forKey: id)
            state.streamClients.remove(id)
        }
    }

    /// Subscribes the connection and returns the state that the GUI starts from.
    func beginStream(for connection: NSXPCConnection) -> CELRuleListState {
        storage.withLock { _ = $0.streamClients.insert(ObjectIdentifier(connection)) }
        return stateSnapshot()
    }

    func broadcastCurrentState() {
        let recipients = subscribedConnections()
        guard !recipients.isEmpty else { return }
        let state = stateSnapshot()
        for connection in recipients {
            deliver(connection, state)
        }
    }

    private func subscribedConnections() -> [NSXPCConnection] {
        storage.withLock { state in
            state.guiClients.filter { state.streamClients.contains($0.key) }.map(\.value)
        }
    }
}
