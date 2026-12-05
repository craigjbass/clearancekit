//
//  ProcessTree.swift
//  Shared
//

import Foundation
import os

// MARK: - ProcessIdentity

struct ProcessIdentity: Hashable {
    let pid: pid_t
    let pidVersion: UInt32
}

// MARK: - ProcessLifecycle

// The raw values cross XPC as integers (AR-16), so they never change.
@objc public enum ProcessLifecycle: Int {
    case running = 0
    case exited = 1
    // The app decodes a value from a newer opfilter as this case and keeps
    // the record. opfilter never sends it.
    case unrecognized = -1
}

// MARK: - ProcessRecord

struct ProcessRecord {
    let identity: ProcessIdentity
    let parentIdentity: ProcessIdentity
    let path: String
    let teamID: String
    let signingID: String
    let uid: uid_t
    let gid: gid_t
    var lifecycle: ProcessLifecycle = .running

    func withParent(_ parent: ProcessIdentity) -> ProcessRecord {
        ProcessRecord(identity: identity, parentIdentity: parent, path: path, teamID: teamID, signingID: signingID, uid: uid, gid: gid, lifecycle: lifecycle)
    }
}

// MARK: - ProcessTree

final class ProcessTree: @unchecked Sendable {
    private struct State {
        var records: [ProcessIdentity: ProcessRecord] = [:]
        var pidIndex: [pid_t: ProcessIdentity] = [:]
        var ancestorCache: [ProcessIdentity: [AncestorInfo]] = [:]
    }

    private let storage = OSAllocatedUnfairLock(initialState: State())

    private static let postExitRetention: TimeInterval = 60
    // Each insert copies the parent's chain while the lock is held. A limit keeps
    // a long fork-and-exit chain from growing that copy without end
    // (GHSA-6wqw-m4hx-95jc). Rules that need an ancestor beyond the limit deny.
    static let maximumAncestorDepth = 64
    private let evictionQueue: DispatchQueue

    init(evictionQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.process-tree-eviction")) {
        self.evictionQueue = evictionQueue
    }

    func insert(_ record: ProcessRecord) {
        storage.withLock { state in
            if let existing = state.pidIndex[record.identity.pid], existing != record.identity {
                state.records[existing] = nil
                state.ancestorCache[existing] = nil
            }
            state.records[record.identity] = record
            state.pidIndex[record.identity.pid] = record.identity
            state.ancestorCache[record.identity] = Self.buildAncestorChain(for: record, state: state)
        }
    }

    func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {
        let retiredImage: ProcessIdentity? = storage.withLock { state in
            let previousKey = Self.resolveIdentity(previousImage, state: state)
            guard let previous = state.records[previousKey] else {
                Self.store(newImage, ancestors: [], state: &state)
                return nil
            }
            let inheritedAncestors = state.ancestorCache[previousKey] ?? []
            state.records[previousKey]?.lifecycle = .exited
            Self.store(newImage.withParent(previous.parentIdentity), ancestors: inheritedAncestors, state: &state)
            return previousKey
        }
        guard let retiredImage else { return }
        scheduleEviction(of: retiredImage)
    }

    func remove(identity: ProcessIdentity) {
        storage.withLock { state in
            state.records[identity]?.lifecycle = .exited
        }
        scheduleEviction(of: identity)
    }

    private func scheduleEviction(of identity: ProcessIdentity) {
        evictionQueue.asyncAfter(deadline: .now() + Self.postExitRetention) { [self] in
            storage.withLock { state in
                state.records[identity] = nil
                state.ancestorCache[identity] = nil
                if state.pidIndex[identity.pid] == identity {
                    state.pidIndex[identity.pid] = nil
                }
            }
        }
    }

    func contains(identity: ProcessIdentity) -> Bool {
        storage.withLock { Self.lookup(identity, state: $0) != nil }
    }

    func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] {
        storage.withLock { state in
            if let cached = state.ancestorCache[identity] { return cached }
            let resolved = Self.resolveIdentity(identity, state: state)
            return state.ancestorCache[resolved] ?? []
        }
    }

    func record(of identity: ProcessIdentity) -> ProcessRecord? {
        storage.withLock { Self.lookup(identity, state: $0) }
    }

    func allRecords() -> [ProcessRecord] {
        storage.withLock { Array($0.records.values) }
    }

    private static func store(_ record: ProcessRecord, ancestors: [AncestorInfo], state: inout State) {
        state.records[record.identity] = record
        state.pidIndex[record.identity.pid] = record.identity
        state.ancestorCache[record.identity] = ancestors
    }

    private static func lookup(_ identity: ProcessIdentity, state: State) -> ProcessRecord? {
        if let record = state.records[identity] { return record }
        guard let indexed = state.pidIndex[identity.pid] else { return nil }
        return state.records[indexed]
    }

    private static func resolveIdentity(_ identity: ProcessIdentity, state: State) -> ProcessIdentity {
        if state.records[identity] != nil { return identity }
        guard let indexed = state.pidIndex[identity.pid], state.records[indexed] != nil else { return identity }
        return indexed
    }

    private static func buildAncestorChain(for record: ProcessRecord, state: State) -> [AncestorInfo] {
        let parentKey = resolveIdentity(record.parentIdentity, state: state)
        guard let parent = state.records[parentKey] else { return [] }
        let parentInfo = AncestorInfo(path: parent.path, teamID: parent.teamID, signingID: parent.signingID, uid: parent.uid, gid: parent.gid)
        guard let parentAncestors = state.ancestorCache[parentKey] else {
            return [parentInfo]
        }
        return [parentInfo] + parentAncestors.prefix(maximumAncestorDepth - 1)
    }

    func replaceAllRecords(with snapshot: [ProcessRecord]) {
        let records = Dictionary(snapshot.map { ($0.identity, $0) }, uniquingKeysWith: { _, latest in latest })
        let pidIndex = Dictionary(records.keys.map { ($0.pid, $0) }, uniquingKeysWith: { _, latest in latest })

        // Parent PIDs are usually lower than child PIDs, so PID order builds
        // most parent chains before their children.
        var snapshotState = State(records: records, pidIndex: pidIndex, ancestorCache: [:])
        for identity in records.keys.sorted(by: { $0.pid < $1.pid }) {
            guard let record = records[identity] else { continue }
            snapshotState.ancestorCache[identity] = Self.buildAncestorChain(for: record, state: snapshotState)
        }

        storage.withLock { state in
            state = snapshotState
        }
    }
}
