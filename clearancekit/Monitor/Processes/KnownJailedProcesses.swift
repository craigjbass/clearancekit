//
//  KnownJailedProcesses.swift
//  clearancekit
//

import Foundation

/// The jailed processes that the processes view has seen. A process that is
/// no longer active stays in the list until there are more inactive
/// processes than the limit; then the one that became inactive first goes.
struct KnownJailedProcesses {
    static let defaultMaximumInactiveProcesses = 200

    private let maximumInactiveProcesses: Int
    private var processesByPID: [pid_t: RunningProcessInfo] = [:]
    private var inactivePIDsOldestFirst: [pid_t] = []
    private(set) var activePIDs: Set<pid_t> = []

    init(maximumInactiveProcesses: Int = defaultMaximumInactiveProcesses) {
        self.maximumInactiveProcesses = maximumInactiveProcesses
    }

    var processes: [RunningProcessInfo] { Array(processesByPID.values) }

    var hasInactiveProcesses: Bool { !inactivePIDsOldestFirst.isEmpty }

    mutating func record(active: [RunningProcessInfo]) {
        let newActivePIDs = Set(active.map { pid_t($0.pid) })
        let newlyInactivePIDs = activePIDs.subtracting(newActivePIDs).sorted()
        inactivePIDsOldestFirst.removeAll { newActivePIDs.contains($0) }
        inactivePIDsOldestFirst.append(contentsOf: newlyInactivePIDs)
        for process in active {
            processesByPID[pid_t(process.pid)] = process
        }
        activePIDs = newActivePIDs
        removeOldestInactiveProcessesOverLimit()
    }

    mutating func clearInactive() {
        for pid in inactivePIDsOldestFirst {
            processesByPID.removeValue(forKey: pid)
        }
        inactivePIDsOldestFirst.removeAll()
    }

    private mutating func removeOldestInactiveProcessesOverLimit() {
        let excess = inactivePIDsOldestFirst.count - maximumInactiveProcesses
        guard excess > 0 else { return }
        for pid in inactivePIDsOldestFirst.prefix(excess) {
            processesByPID.removeValue(forKey: pid)
        }
        inactivePIDsOldestFirst.removeFirst(excess)
    }
}
