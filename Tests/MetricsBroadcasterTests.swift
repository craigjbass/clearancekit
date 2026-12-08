//
//  MetricsBroadcasterTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("MetricsBroadcaster")
struct MetricsBroadcasterTests {

    private enum TimerState: Equatable {
        case neverStarted
        case running
        case stopped
    }

    private enum TimerCall: Equatable {
        case start
        case stop
    }

    private final class FakeMetricsTimer: MetricsTimerControlling, @unchecked Sendable {
        private let lock = OSAllocatedUnfairLock<(state: TimerState, calls: [TimerCall])>(initialState: (.neverStarted, []))
        var state: TimerState { lock.withLock { $0.state } }
        var calls: [TimerCall] { lock.withLock { $0.calls } }

        func start() {
            let previous = lock.withLock { timer in
                defer { timer.state = .running; timer.calls.append(.start) }
                return timer.state
            }
            if previous == .running { Issue.record("FakeMetricsTimer: start() called while the timer is running") }
        }

        func stop() {
            let previous = lock.withLock { timer in
                defer { timer.state = .stopped; timer.calls.append(.stop) }
                return timer.state
            }
            if previous != .running { Issue.record("FakeMetricsTimer: stop() called while the timer is not running") }
        }
    }

    @Test("first subscriber starts the timer")
    func firstSubscriberStartsTimer() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let conn = NSXPCConnection()
        broadcaster.addClient(conn)

        broadcaster.beginStream(for: conn)

        #expect(timer.state == .running)
        #expect(timer.calls == [.start])
    }

    @Test("second subscriber does not restart the timer")
    func secondSubscriberDoesNotRestartTimer() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let connA = NSXPCConnection()
        let connB = NSXPCConnection()
        broadcaster.addClient(connA)
        broadcaster.addClient(connB)

        broadcaster.beginStream(for: connA)
        broadcaster.beginStream(for: connB)

        #expect(timer.state == .running)
        #expect(timer.calls == [.start])
    }

    @Test("last unsubscribe stops the timer")
    func lastUnsubscribeStopsTimer() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let connA = NSXPCConnection()
        let connB = NSXPCConnection()
        broadcaster.addClient(connA)
        broadcaster.addClient(connB)
        broadcaster.beginStream(for: connA)
        broadcaster.beginStream(for: connB)

        broadcaster.endStream(for: connA)
        #expect(timer.state == .running)

        broadcaster.endStream(for: connB)
        #expect(timer.state == .stopped)
        #expect(timer.calls == [.start, .stop])
    }

    @Test("removeClient unsubscribes and stops the timer")
    func removeClientUnsubscribesAndStopsTimer() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let conn = NSXPCConnection()
        broadcaster.addClient(conn)
        broadcaster.beginStream(for: conn)

        broadcaster.removeClient(conn)

        #expect(timer.state == .stopped)
        #expect(timer.calls == [.start, .stop])
    }

    @Test("removeClient for a non-subscriber leaves the timer running")
    func removeClientForNonSubscriberLeavesTimerRunning() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let connA = NSXPCConnection()
        let connB = NSXPCConnection()
        broadcaster.addClient(connA)
        broadcaster.addClient(connB)
        broadcaster.beginStream(for: connA)

        broadcaster.removeClient(connB)

        #expect(timer.state == .running)
        #expect(timer.calls == [.start])
    }

    @Test("a new subscriber after the last unsubscribe starts the timer again")
    func newSubscriberAfterStopRestartsTimer() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let conn = NSXPCConnection()
        broadcaster.addClient(conn)
        broadcaster.beginStream(for: conn)
        broadcaster.endStream(for: conn)

        broadcaster.beginStream(for: conn)

        #expect(timer.state == .running)
        #expect(timer.calls == [.start, .stop, .start])
    }

    @Test("double endStream is idempotent")
    func doubleEndStreamIsIdempotent() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let conn = NSXPCConnection()
        broadcaster.addClient(conn)
        broadcaster.beginStream(for: conn)

        broadcaster.endStream(for: conn)
        broadcaster.endStream(for: conn)

        #expect(timer.state == .stopped)
        #expect(timer.calls == [.start, .stop])
    }

    private func makeSnapshot() -> PipelineMetricsSnapshot {
        PipelineMetricsSnapshot(
            eventBufferEnqueueCount: 0,
            eventBufferDropCount: 0,
            hotPathProcessedCount: 0,
            hotPathRespondedCount: 0,
            slowQueueEnqueueCount: 0,
            slowQueueDropCount: 0,
            slowPathProcessedCount: 0,
            jailEvaluatedCount: 0,
            jailDenyCount: 0,
            shadowEvaluatedCount: 0,
            shadowMismatchCount: 0,
            shadowErrorCount: 0,
            shadowDropCount: 0,
            shadowCompileFailureCount: 0,
            shadowCELOnlyCount: 0,
            shadowEvaluationNanoseconds: 0,
            currentEngineEvaluationNanoseconds: 0,
            activeRuleCount: 0,
            ruleAllowsCached: 0,
            ruleAllowsUncached: 0,
            timestamp: Date()
        )
    }

    @Test("broadcast with no subscribers leaves the timer not started")
    func broadcastWithNoSubscribersLeavesTimerNotStarted() {
        let timer = FakeMetricsTimer()
        let broadcaster = MetricsBroadcaster(timerController: timer)
        let conn = NSXPCConnection()
        broadcaster.addClient(conn)

        broadcaster.broadcast(makeSnapshot())

        #expect(timer.state == .neverStarted)
        #expect(timer.calls == [])
    }
}
