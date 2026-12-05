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
/// The mute set is the union of a permanent selection, the expanded policy,
/// the discovery paths, and the expansions recorded from namespace events.
/// Every change mutes the new event types first and unmutes the old ones last,
/// so no target is uncovered between the two steps.
final class PathMuteController: @unchecked Sendable {
    typealias RefreshScheduler = (@escaping () -> Void) -> Void

    private struct RecordedExpansion {
        let events: Set<es_event_type_t>
        let changeSequence: Int
    }

    private struct State {
        var client: OpaquePointer?
        var rules: [FAARule] = []
        var expandableRules: [FAARule] = []
        var policyGeneration = 0
        var policySelection: MuteSelection = [:]
        var discoverySelection: MuteSelection = [:]
        var recordedExpansions: [MuteTarget: RecordedExpansion] = [:]
        var changeSequence = 0
        var appliedSelection: MuteSelection = [:]
        var deferredRefreshPending = false
    }

    private struct RefreshStart {
        let rules: [FAARule]
        let policyGeneration: Int
        let changeSequence: Int
    }

    private let esAPI: any EndpointSecurityAPI
    private let permanentSelection: MuteSelection
    private let listDirectory: (String) -> DirectoryListing
    private let scheduleRefresh: RefreshScheduler
    private let scheduleDeferredRefresh: RefreshScheduler
    private let state = OSAllocatedUnfairLock(uncheckedState: State())

    init(
        esAPI: any EndpointSecurityAPI,
        permanentSelection: MuteSelection,
        listDirectory: @escaping (String) -> DirectoryListing,
        scheduleRefresh: @escaping RefreshScheduler,
        scheduleDeferredRefresh: @escaping RefreshScheduler
    ) {
        self.esAPI = esAPI
        self.permanentSelection = permanentSelection
        self.listDirectory = listDirectory
        self.scheduleRefresh = scheduleRefresh
        self.scheduleDeferredRefresh = scheduleDeferredRefresh
    }

    func start(client: OpaquePointer, rules: [FAARule]) {
        state.withLockUnchecked { $0.client = client }
        updatePolicy(rules)
    }

    /// Mutes each rule up to its first wildcard at once, then schedules the
    /// expansion. The broad mute covers the rules while the directories are listed.
    func updatePolicy(_ rules: [FAARule]) {
        state.withLockUnchecked { state in
            state.rules = rules
            state.expandableRules = rules.filter { wildcardWatchDirectory(for: $0.protectedPathPrefix) != nil }
            state.policyGeneration += 1
            state.policySelection = broadMuteSelection(for: rules)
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
    /// before the operation completes.
    func recordNamespaceChange(at path: String) -> NamespaceChangeOutcome {
        state.withLockUnchecked { state in
            let additions = newEntryMuteSelection(at: path, rules: state.expandableRules)
            let alreadyApplied = additions.allSatisfy { target, events in
                state.appliedSelection[target, default: []].isSuperset(of: events)
            }
            guard !alreadyApplied else { return .expansionsUnchanged }
            state.changeSequence += 1
            for (target, events) in additions {
                let recordedEvents = state.recordedExpansions[target]?.events ?? []
                state.recordedExpansions[target] = RecordedExpansion(events: recordedEvents.union(events), changeSequence: state.changeSequence)
            }
            apply(&state)
            return .expansionsAdded
        }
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
    /// expansion. Expansions recorded after the listing started stay muted, because
    /// the listing can miss them. A refresh that a newer policy overtakes is dropped.
    func refreshExpansions() {
        let start = state.withLockUnchecked { state in
            RefreshStart(rules: state.rules, policyGeneration: state.policyGeneration, changeSequence: state.changeSequence)
        }
        let expandedSelection = expandedMuteSelection(for: start.rules, listDirectory: listDirectory)
        state.withLockUnchecked { state in
            guard state.policyGeneration == start.policyGeneration else { return }
            state.policySelection = expandedSelection
            state.recordedExpansions = state.recordedExpansions.filter { $0.value.changeSequence > start.changeSequence }
            apply(&state)
        }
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
        logger.error("Failed to \(action, privacy: .public) target path \(target.path, privacy: .private) — the next update tries again")
    }
}

private extension MuteSelection {
    mutating func removeEvents(_ events: Set<es_event_type_t>, from target: MuteTarget) {
        let remaining = self[target, default: []].subtracting(events)
        self[target] = remaining.isEmpty ? nil : remaining
    }
}
