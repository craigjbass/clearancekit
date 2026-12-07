//
//  PathMuteController.swift
//  opfilter
//

import EndpointSecurity
import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "path-mute")

enum NamespaceChangeOutcome {
    case expansionsAdded
    case expansionsUnchanged
}

/// Owns the target-path mute set of one ES client under inverted target muting.
///
/// The mute set is the union of a permanent selection, the expanded permanent
/// patterns and policy, the discovery paths, and the expansions recorded from
/// namespace events.
/// Every change mutes the new event types first and unmutes the old ones last,
/// so no target is uncovered between the two steps.
final class PathMuteController: @unchecked Sendable {
    typealias RefreshScheduler = (@escaping () -> Void) -> Void

    // completionDeadline is the latest time at which the operation that added the
    // entry can still complete. A listing that starts before it can miss the entry.
    private struct RecordedExpansion {
        let events: Set<es_event_type_t>
        let completionDeadline: UInt64
    }

    private struct State {
        var client: OpaquePointer?
        var patterns: [String] = []
        var expandablePatterns: [String] = []
        var policyGeneration = 0
        var policySelection: MuteSelection = [:]
        var discoverySelection: MuteSelection = [:]
        var recordedExpansions: [MuteTarget: RecordedExpansion] = [:]
        var appliedSelection: MuteSelection = [:]
        var deferredRefreshPending = false
    }

    private struct RefreshStart {
        let patterns: [String]
        let policyGeneration: Int
    }

    private let esAPI: any EndpointSecurityAPI
    private let permanentSelection: MuteSelection
    private let permanentPatterns: [String]
    private let listDirectory: (String) -> DirectoryListing
    private let scheduleRefresh: RefreshScheduler
    private let scheduleDeferredRefresh: RefreshScheduler
    private let currentTime: () -> UInt64
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(
        esAPI: any EndpointSecurityAPI,
        permanentSelection: MuteSelection,
        permanentPatterns: [String],
        listDirectory: @escaping (String) -> DirectoryListing,
        scheduleRefresh: @escaping RefreshScheduler,
        scheduleDeferredRefresh: @escaping RefreshScheduler,
        currentTime: @escaping () -> UInt64
    ) {
        self.esAPI = esAPI
        self.permanentSelection = permanentSelection
        self.permanentPatterns = permanentPatterns
        self.listDirectory = listDirectory
        self.scheduleRefresh = scheduleRefresh
        self.scheduleDeferredRefresh = scheduleDeferredRefresh
        self.currentTime = currentTime
    }

    func start(client: OpaquePointer, patterns: [String]) {
        state.withLockUnchecked { $0.client = client }
        updatePolicy(patterns: patterns)
    }

    /// Mutes each permanent pattern and policy pattern up to its first wildcard
    /// at once, then schedules the expansion. The broad mute covers the patterns
    /// while the directories are listed.
    func updatePolicy(patterns policyPatterns: [String]) {
        let patterns = permanentPatterns + policyPatterns
        state.withLockUnchecked { state in
            state.patterns = patterns
            state.expandablePatterns = patterns.filter { wildcardWatchDirectory(for: $0) != nil }
            state.policyGeneration += 1
            state.policySelection = broadMuteSelection(for: patterns)
            apply(&state)
        }
        scheduleRefresh { [self] in refreshExpansions() }
    }

    func setDiscoveryPaths(_ paths: [String]) {
        state.withLockUnchecked { state in
            state.discoverySelection = Set(paths).reduce(into: MuteSelection()) { selection, path in
                selection[MuteTarget(path: path, kind: .prefix)] = MutedEventTypes.policyFileEvents
            }
            apply(&state)
        }
    }

    /// Mutes the expansions that a new entry at `path` adds. Call this from the
    /// ES handler before the event is answered, so the new subtree is covered
    /// before the operation completes. `completionDeadline` is the latest time,
    /// in `currentTime` units, at which the operation can complete.
    func recordNamespaceChange(at path: String, completesBy completionDeadline: UInt64) -> NamespaceChangeOutcome {
        state.withLockUnchecked { state in
            let additions = newEntryMuteSelection(at: path, patterns: state.expandablePatterns)
            let alreadyApplied = additions.allSatisfy { target, events in
                state.appliedSelection[target, default: []].isSuperset(of: events)
            }
            guard !alreadyApplied else {
                extendRecordedExpansions(of: additions, to: completionDeadline, in: &state)
                return .expansionsUnchanged
            }
            for (target, events) in additions {
                state.recordedExpansions[target] = recordedExpansion(state.recordedExpansions[target], adding: events, completesBy: completionDeadline)
            }
            apply(&state)
            return .expansionsAdded
        }
    }

    // A second operation on a recorded entry can complete after the first one.
    // Its expansion stays until the later operation completes.
    private func extendRecordedExpansions(of additions: MuteSelection, to completionDeadline: UInt64, in state: inout State) {
        for (target, events) in additions {
            guard let recorded = state.recordedExpansions[target] else { continue }
            state.recordedExpansions[target] = recordedExpansion(recorded, adding: events, completesBy: completionDeadline)
        }
    }

    private func recordedExpansion(_ recorded: RecordedExpansion?, adding events: Set<es_event_type_t>, completesBy completionDeadline: UInt64) -> RecordedExpansion {
        guard let recorded else { return RecordedExpansion(events: events, completionDeadline: completionDeadline) }
        return RecordedExpansion(
            events: recorded.events.union(events),
            completionDeadline: max(recorded.completionDeadline, completionDeadline)
        )
    }

    /// Schedules one deferred refresh to narrow the recorded expansions to the
    /// listing. Requests made before that refresh starts are combined into it.
    func requestDeferredRefresh() {
        let alreadyPending = state.withLockUnchecked { state in
            let pending = state.deferredRefreshPending
            state.deferredRefreshPending = true
            return pending
        }
        guard !alreadyPending else { return }
        scheduleDeferredRefresh { [self] in
            state.withLockUnchecked { $0.deferredRefreshPending = false }
            refreshExpansions()
        }
    }

    /// Lists the wildcard directories and replaces the policy selection with the
    /// expansion. A recorded expansion stays muted while its operation can still
    /// complete after the listing started, because the listing can miss the entry.
    /// Another deferred refresh then narrows it. A refresh that a newer policy
    /// overtakes is dropped.
    func refreshExpansions() {
        let start = state.withLockUnchecked { state in
            RefreshStart(patterns: state.patterns, policyGeneration: state.policyGeneration)
        }
        let listingStart = currentTime()
        let expandedSelection = expandedMuteSelection(for: start.patterns, listDirectory: listDirectory)
        let expansionsKept = state.withLockUnchecked { state in
            guard state.policyGeneration == start.policyGeneration else { return false }
            state.policySelection = expandedSelection
            state.recordedExpansions = state.recordedExpansions.filter { $0.value.completionDeadline >= listingStart }
            apply(&state)
            return !state.recordedExpansions.isEmpty
        }
        guard expansionsKept else { return }
        requestDeferredRefresh()
    }

    private func apply(_ state: inout State) {
        guard let client = state.client else { return }
        let desired = merged([
            permanentSelection,
            state.policySelection,
            state.discoverySelection,
            state.recordedExpansions.mapValues(\.events),
        ])
        var applied = desired
        for (target, events) in eventsAdded(from: state.appliedSelection, to: desired) {
            let outcome = esAPI.mutePathEvents(client, target.path, target.kind.esMutePathType, Array(events))
            guard outcome != ES_RETURN_SUCCESS else { continue }
            logFailure(action: "mute", target: target)
            applied.removeEvents(events, from: target)
        }
        for (target, events) in eventsAdded(from: desired, to: state.appliedSelection) {
            let outcome = esAPI.unmutePathEvents(client, target.path, target.kind.esMutePathType, Array(events))
            guard outcome != ES_RETURN_SUCCESS else { continue }
            logFailure(action: "unmute", target: target)
            applied[target, default: []].formUnion(events)
        }
        state.appliedSelection = applied
    }

    private func eventsAdded(from current: MuteSelection, to desired: MuteSelection) -> MuteSelection {
        desired.reduce(into: MuteSelection()) { added, entry in
            let newEvents = entry.value.subtracting(current[entry.key, default: []])
            guard !newEvents.isEmpty else { return }
            added[entry.key] = newEvents
        }
    }

    private func logFailure(action: String, target: MuteTarget) {
        logger.error("Failed to \(action, privacy: .public) target path \(target.path, privacy: .private(mask: .hash)) — the next update tries again")
    }
}

private extension MuteSelection {
    mutating func removeEvents(_ events: Set<es_event_type_t>, from target: MuteTarget) {
        let remaining = self[target, default: []].subtracting(events)
        self[target] = remaining.isEmpty ? nil : remaining
    }
}
