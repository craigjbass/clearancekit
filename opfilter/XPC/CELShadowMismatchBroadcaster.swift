//
//  CELShadowMismatchBroadcaster.swift
//  opfilter
//
//  Owns the subscription set for the CEL shadow stream. The shadow queue calls
//  the broadcast methods, so they only take the lock to copy the recipients and
//  then send one-way XPC messages that do not wait for the GUI.
//

import Foundation
import os

final class CELShadowMismatchBroadcaster: @unchecked Sendable {
    private struct State {
        var guiClients: [ObjectIdentifier: NSXPCConnection] = [:]
        var streamClients: Set<ObjectIdentifier> = []
    }

    private let storage = OSAllocatedUnfairLock(initialState: State())
    private let mismatchSnapshot: @Sendable () -> [CELShadowMismatch]
    private let compileFailureSnapshot: @Sendable () -> [CELShadowCompileFailure]
    private let deliverMismatch: @Sendable (NSXPCConnection, CELShadowMismatch) -> Void
    private let deliverCompileFailures: @Sendable (NSXPCConnection, [CELShadowCompileFailure]) -> Void

    init(
        mismatchSnapshot: @escaping @Sendable () -> [CELShadowMismatch],
        compileFailureSnapshot: @escaping @Sendable () -> [CELShadowCompileFailure],
        deliverMismatch: @escaping @Sendable (NSXPCConnection, CELShadowMismatch) -> Void = { connection, mismatch in
            connection.clientProxy(for: "celShadowMismatchRecorded")?.celShadowMismatchRecorded(mismatch)
        },
        deliverCompileFailures: @escaping @Sendable (NSXPCConnection, [CELShadowCompileFailure]) -> Void = { connection, failures in
            connection.clientProxy(for: "celShadowCompileFailuresUpdated")?.celShadowCompileFailuresUpdated(failures)
        }
    ) {
        self.mismatchSnapshot = mismatchSnapshot
        self.compileFailureSnapshot = compileFailureSnapshot
        self.deliverMismatch = deliverMismatch
        self.deliverCompileFailures = deliverCompileFailures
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
    func beginStream(for connection: NSXPCConnection) -> CELShadowStreamState {
        storage.withLock { _ = $0.streamClients.insert(ObjectIdentifier(connection)) }
        return CELShadowStreamState(
            mismatches: mismatchSnapshot(),
            compileFailures: compileFailureSnapshot()
        )
    }

    func endStream(for connection: NSXPCConnection) {
        storage.withLock { _ = $0.streamClients.remove(ObjectIdentifier(connection)) }
    }

    func broadcast(_ mismatch: CELShadowMismatch) {
        for connection in subscribedConnections() {
            deliverMismatch(connection, mismatch)
        }
    }

    func broadcast(compileFailures: [CELShadowCompileFailure]) {
        for connection in subscribedConnections() {
            deliverCompileFailures(connection, compileFailures)
        }
    }

    private func subscribedConnections() -> [NSXPCConnection] {
        storage.withLock { state in
            state.guiClients.filter { state.streamClients.contains($0.key) }.map(\.value)
        }
    }
}
