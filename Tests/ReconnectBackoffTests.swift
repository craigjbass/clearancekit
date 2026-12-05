//
//  ReconnectBackoffTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("ReconnectBackoff")
struct ReconnectBackoffTests {

    @Test("the first reconnect waits the initial delay")
    func firstDelayIsInitialDelay() {
        let backoff = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 3)

        #expect(backoff.nextDelay == 5)
    }

    @Test("each attempt doubles the delay")
    func delayDoublesAfterEachAttempt() {
        var backoff = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 3)

        backoff.recordAttempt()
        #expect(backoff.nextDelay == 10)
        backoff.recordAttempt()
        #expect(backoff.nextDelay == 20)
    }

    @Test("the delay does not grow past the maximum")
    func delayStopsAtMaximum() {
        var backoff = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 3)

        for _ in 0..<20 { backoff.recordAttempt() }

        #expect(backoff.nextDelay == 60)
    }

    @Test("the status is retrying until the attempt limit")
    func retryingUntilLimit() {
        var backoff = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 3)

        backoff.recordAttempt()
        backoff.recordAttempt()

        #expect(backoff.status == .retrying)
    }

    @Test("the status is failing after the attempt limit")
    func failingAfterLimit() {
        var backoff = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 3)

        for _ in 0..<3 { backoff.recordAttempt() }

        #expect(backoff.status == .failing)
    }

    @Test("a successful connection resets the delay and the status")
    func resetAfterConnection() {
        var backoff = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 3)
        for _ in 0..<5 { backoff.recordAttempt() }

        backoff.reset()

        #expect(backoff.nextDelay == 5)
        #expect(backoff.status == .retrying)
    }
}
