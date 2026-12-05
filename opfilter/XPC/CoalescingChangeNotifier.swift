//
//  CoalescingChangeNotifier.swift
//  opfilter
//
//  Turns a burst of change notes into one delivery after a fixed interval.
//

import Foundation
import os

final class CoalescingChangeNotifier: @unchecked Sendable {
    typealias Schedule = @Sendable (DispatchTimeInterval, @escaping @Sendable () -> Void) -> Void

    private let interval: DispatchTimeInterval
    private let schedule: Schedule
    private let deliver: @Sendable () -> Void
    private let deliveryIsScheduled = OSAllocatedUnfairLock(initialState: false)

    init(interval: DispatchTimeInterval, schedule: @escaping Schedule, deliver: @escaping @Sendable () -> Void) {
        self.interval = interval
        self.schedule = schedule
        self.deliver = deliver
    }

    func noteChange() {
        let alreadyScheduled = deliveryIsScheduled.withLock { isScheduled -> Bool in
            defer { isScheduled = true }
            return isScheduled
        }
        guard !alreadyScheduled else { return }
        schedule(interval) { [self] in
            deliveryIsScheduled.withLock { $0 = false }
            deliver()
        }
    }
}
