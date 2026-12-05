//
//  ReconnectBackoff.swift
//  clearancekit
//

import Foundation

/// The delay before the app tries again to connect to opfilter. The delay
/// doubles after each attempt, up to a maximum. After a number of attempts
/// the status changes to `.failing` so that the app can tell the user.
struct ReconnectBackoff {
    enum Status: Equatable {
        case retrying
        case failing
    }

    static let standard = ReconnectBackoff(initialDelay: 5, maximumDelay: 60, attemptsBeforeFailing: 6)

    private let initialDelay: TimeInterval
    private let maximumDelay: TimeInterval
    private let attemptsBeforeFailing: Int
    private var attempts = 0

    init(initialDelay: TimeInterval, maximumDelay: TimeInterval, attemptsBeforeFailing: Int) {
        self.initialDelay = initialDelay
        self.maximumDelay = maximumDelay
        self.attemptsBeforeFailing = attemptsBeforeFailing
    }

    var nextDelay: TimeInterval {
        min(initialDelay * pow(2, Double(attempts)), maximumDelay)
    }

    var status: Status {
        attempts >= attemptsBeforeFailing ? .failing : .retrying
    }

    mutating func recordAttempt() {
        attempts += 1
    }

    mutating func reset() {
        attempts = 0
    }
}
