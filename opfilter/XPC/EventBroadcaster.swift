//
//  EventBroadcaster.swift
//  opfilter
//
//  Manages connected GUI clients and the recent-event history ring buffer.
//  XPCServer holds one broadcaster and routes both events and state
//  updates through it.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "event-broadcaster")

// MARK: - EventBroadcaster

final class EventBroadcaster: @unchecked Sendable {
    private struct State {
        var guiClients: [ObjectIdentifier: NSXPCConnection] = [:]
        var allowStreamClients: Set<ObjectIdentifier> = []
        var quietStreamClients: Set<ObjectIdentifier> = []
        var activeJailedProcessStreamClients: Set<ObjectIdentifier> = []
        var recentEvents: [FolderOpenEvent] = []
        var recentTamperEvents: [TamperAttemptEvent] = []
    }

    private let storage: OSAllocatedUnfairLock<State>
    private let maxHistoryCount: Int
    private let deliverFolderOpened: @Sendable (NSXPCConnection, FolderOpenEvent) -> Void
    private let deliverActiveJailedProcesses: @Sendable (NSXPCConnection, [RunningProcessInfo]) -> Void

    init(
        maxHistoryCount: Int = 1000,
        deliverFolderOpened: @escaping @Sendable (NSXPCConnection, FolderOpenEvent) -> Void = { connection, event in
            connection.clientProxy(for: "folderOpened")?.folderOpened(event)
        },
        deliverActiveJailedProcesses: @escaping @Sendable (NSXPCConnection, [RunningProcessInfo]) -> Void = { connection, processes in
            connection.clientProxy(for: "activeJailedProcessesUpdated")?.activeJailedProcessesUpdated(processes)
        }
    ) {
        self.storage = OSAllocatedUnfairLock(initialState: State())
        self.maxHistoryCount = maxHistoryCount
        self.deliverFolderOpened = deliverFolderOpened
        self.deliverActiveJailedProcesses = deliverActiveJailedProcesses
    }

    // MARK: - Client management

    /// Registers a connection and returns the updated client count.
    @discardableResult
    func addClient(_ connection: NSXPCConnection) -> Int {
        storage.withLock { state in
            state.guiClients[ObjectIdentifier(connection)] = connection
            return state.guiClients.count
        }
    }

    /// Removes a connection and returns the updated client count.
    @discardableResult
    func removeClient(_ connection: NSXPCConnection) -> Int {
        storage.withLock { state in
            let id = ObjectIdentifier(connection)
            state.guiClients.removeValue(forKey: id)
            state.allowStreamClients.remove(id)
            state.quietStreamClients.remove(id)
            state.activeJailedProcessStreamClients.remove(id)
            return state.guiClients.count
        }
    }

    // MARK: - Allow-event stream subscription

    /// Subscribes the connection to allow events and delivers the recent allow events to it, newest first.
    func beginAllowStream(for connection: NSXPCConnection) {
        let backfill = storage.withLock { state -> [FolderOpenEvent] in
            state.allowStreamClients.insert(ObjectIdentifier(connection))
            return state.recentEvents.filter(\.accessAllowed).reversed()
        }
        deliver(backfill, to: connection)
    }

    func endAllowStream(for connection: NSXPCConnection) {
        storage.withLock { state in
            state.allowStreamClients.remove(ObjectIdentifier(connection))
        }
    }

    var allowStreamClientCount: Int {
        storage.withLock { $0.allowStreamClients.count }
    }

    // MARK: - Quiet-deny stream subscription

    /// Subscribes the connection to quiet denies and delivers the recent quiet denies to it, newest first.
    func beginQuietStream(for connection: NSXPCConnection) {
        let backfill = storage.withLock { state -> [FolderOpenEvent] in
            state.quietStreamClients.insert(ObjectIdentifier(connection))
            return state.recentEvents.filter(\.isQuietDeny).reversed()
        }
        deliver(backfill, to: connection)
    }

    func endQuietStream(for connection: NSXPCConnection) {
        storage.withLock { state in
            state.quietStreamClients.remove(ObjectIdentifier(connection))
        }
    }

    // MARK: - Active jailed process stream subscription

    /// Subscribes the connection to active jailed process updates. Only a client
    /// that subscribes gets the push, because an older app that does not know the
    /// selector invalidates the connection when the selector arrives (ADR-A11).
    func beginActiveJailedProcessStream(for connection: NSXPCConnection) {
        storage.withLock { state in
            state.activeJailedProcessStreamClients.insert(ObjectIdentifier(connection))
        }
    }

    var hasActiveJailedProcessStreamClients: Bool {
        storage.withLock { !$0.activeJailedProcessStreamClients.isEmpty }
    }

    func broadcastActiveJailedProcesses(_ processes: [RunningProcessInfo]) {
        let recipients = storage.withLock { state in
            state.guiClients.filter { state.activeJailedProcessStreamClients.contains($0.key) }.map(\.value)
        }
        for connection in recipients {
            deliverActiveJailedProcesses(connection, processes)
        }
    }

    private func deliver(_ backfill: [FolderOpenEvent], to connection: NSXPCConnection) {
        for event in backfill {
            deliverFolderOpened(connection, event)
        }
    }

    // MARK: - Event broadcasting

    /// Appends the event to the history ring buffer and delivers it to registered clients.
    /// Allow events go only to clients that called beginAllowStream, and quiet denies only to clients that called beginQuietStream.
    /// Every other deny goes to all clients.
    func broadcast(_ event: FolderOpenEvent) {
        let recipients = storage.withLock { state -> [NSXPCConnection] in
            state.recentEvents.append(event)
            if state.recentEvents.count > maxHistoryCount {
                state.recentEvents.removeFirst(state.recentEvents.count - maxHistoryCount)
            }
            let allClients = Array(state.guiClients.values)
            if event.accessAllowed {
                return allClients.filter { state.allowStreamClients.contains(ObjectIdentifier($0)) }
            }
            if event.isQuietDeny {
                return allClients.filter { state.quietStreamClients.contains(ObjectIdentifier($0)) }
            }
            return allClients
        }
        for connection in recipients {
            deliverFolderOpened(connection, event)
        }
    }

    func recentEvents(for connection: NSXPCConnection) -> [FolderOpenEvent] {
        storage.withLock { state in
            guard state.quietStreamClients.contains(ObjectIdentifier(connection)) else {
                return state.recentEvents.filter { !$0.isQuietDeny }
            }
            return state.recentEvents
        }
    }

    func broadcast(_ event: TamperAttemptEvent) {
        let clients = storage.withLock { state -> [NSXPCConnection] in
            state.recentTamperEvents.append(event)
            if state.recentTamperEvents.count > maxHistoryCount {
                state.recentTamperEvents.removeFirst(state.recentTamperEvents.count - maxHistoryCount)
            }
            return Array(state.guiClients.values)
        }
        for conn in clients {
            conn.clientProxy(for: "tamperAttemptDenied")?.tamperAttemptDenied(event)
        }
    }

    func recentTamperEvents() -> [TamperAttemptEvent] {
        storage.withLock { $0.recentTamperEvents }
    }

    // MARK: - State broadcasting

    /// Calls `send` once for each currently-registered client.
    func broadcastToAllClients(_ send: (ClientProtocol) -> Void) {
        let clients = storage.withLock { Array($0.guiClients.values) }
        for conn in clients {
            guard let proxy = conn.clientProxy(for: "state broadcast") else { continue }
            send(proxy)
        }
    }
}

// MARK: - AuthorizationBroadcasting

extension EventBroadcaster: AuthorizationBroadcasting {
    func requestAuthorizationFromFirstClient(
        processName: String,
        signingID: String,
        teamID: String,
        pid: Int,
        pidVersion: UInt32,
        path: String,
        isWrite: Bool,
        remainingSeconds: Double,
        ancestors: [AncestorInfo],
        protectedPaths: [String],
        reply: @escaping (Bool) -> Void
    ) {
        let connection: NSXPCConnection? = storage.withLock { $0.guiClients.values.first }
        guard let connection else {
            reply(false)
            return
        }
        let alreadyReplied = OSAllocatedUnfairLock(initialState: false)
        let safeReply: (Bool) -> Void = { allowed in
            let skip = alreadyReplied.withLock { replied -> Bool in
                if replied { return true }
                replied = true
                return false
            }
            guard !skip else { return }
            reply(allowed)
        }
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in
            safeReply(false)
        } as? ClientProtocol
        guard let proxy else {
            safeReply(false)
            return
        }
        proxy.requestAuthorization(
            processName: processName,
            signingID: signingID,
            teamID: teamID,
            pid: pid,
            pidVersion: pidVersion,
            path: path,
            isWrite: isWrite,
            remainingSeconds: remainingSeconds,
            ancestors: ancestors,
            protectedPaths: protectedPaths,
            withReply: safeReply
        )
    }
}
