//
//  ServiceListAvailabilityTests.swift
//  clearancekitTests
//

import Testing

@Suite("ServiceListAvailability")
struct ServiceListAvailabilityTests {

    @Test("a list is not available when the app is not connected, even after a push")
    func notConnectedAfterPush() {
        #expect(ServiceListAvailability(isConnected: false, pushState: .received) == .notConnected)
    }

    @Test("a list is not available when the app is not connected and has no push")
    func notConnectedBeforePush() {
        #expect(ServiceListAvailability(isConnected: false, pushState: .awaitingFirstPush) == .notConnected)
    }

    @Test("a list is loading when the app is connected but has no push yet")
    func loadingBeforeFirstPush() {
        #expect(ServiceListAvailability(isConnected: true, pushState: .awaitingFirstPush) == .loading)
    }

    @Test("a list is available when the app is connected and has a push")
    func availableAfterPush() {
        #expect(ServiceListAvailability(isConnected: true, pushState: .received) == .available)
    }
}
