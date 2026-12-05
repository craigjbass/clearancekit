//
//  CoalescingChangeNotifierTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("CoalescingChangeNotifier")
struct CoalescingChangeNotifierTests {

    private final class FakeDelayedScheduler: @unchecked Sendable {
        private let pending = OSAllocatedUnfairLock(initialState: [(delay: DispatchTimeInterval, work: @Sendable () -> Void)]())

        var schedule: CoalescingChangeNotifier.Schedule {
            { [self] delay, work in
                pending.withLock { $0.append((delay, work)) }
            }
        }

        var scheduledDelays: [DispatchTimeInterval] {
            pending.withLock { $0.map(\.delay) }
        }

        func runScheduledWork() {
            let due = pending.withLock { queue -> [@Sendable () -> Void] in
                let works = queue.map(\.work)
                queue.removeAll()
                return works
            }
            for work in due { work() }
        }
    }

    private final class FakeDeliveryCounter: @unchecked Sendable {
        private let count = OSAllocatedUnfairLock(initialState: 0)

        var deliver: @Sendable () -> Void {
            { [self] in count.withLock { $0 += 1 } }
        }

        var deliveries: Int { count.withLock { $0 } }
    }

    @Test("a burst of changes sends one delivery")
    func burstOfChangesSendsOneDelivery() {
        let scheduler = FakeDelayedScheduler()
        let counter = FakeDeliveryCounter()
        let notifier = CoalescingChangeNotifier(interval: .milliseconds(500), schedule: scheduler.schedule, deliver: counter.deliver)

        notifier.noteChange()
        notifier.noteChange()
        notifier.noteChange()
        scheduler.runScheduledWork()

        #expect(counter.deliveries == 1)
    }

    @Test("a change waits for the interval before the delivery")
    func changeWaitsForInterval() {
        let scheduler = FakeDelayedScheduler()
        let counter = FakeDeliveryCounter()
        let notifier = CoalescingChangeNotifier(interval: .milliseconds(500), schedule: scheduler.schedule, deliver: counter.deliver)

        notifier.noteChange()

        #expect(counter.deliveries == 0)
        #expect(scheduler.scheduledDelays == [.milliseconds(500)])
    }

    @Test("a change after a delivery sends a second delivery")
    func changeAfterDeliverySendsSecondDelivery() {
        let scheduler = FakeDelayedScheduler()
        let counter = FakeDeliveryCounter()
        let notifier = CoalescingChangeNotifier(interval: .milliseconds(500), schedule: scheduler.schedule, deliver: counter.deliver)

        notifier.noteChange()
        scheduler.runScheduledWork()
        notifier.noteChange()
        scheduler.runScheduledWork()

        #expect(counter.deliveries == 2)
    }

    @Test("no change sends no delivery")
    func noChangeSendsNoDelivery() {
        let scheduler = FakeDelayedScheduler()
        let counter = FakeDeliveryCounter()
        _ = CoalescingChangeNotifier(interval: .milliseconds(500), schedule: scheduler.schedule, deliver: counter.deliver)

        scheduler.runScheduledWork()

        #expect(counter.deliveries == 0)
        #expect(scheduler.scheduledDelays.isEmpty)
    }
}
