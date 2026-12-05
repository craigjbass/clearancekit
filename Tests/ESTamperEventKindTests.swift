//
//  ESTamperEventKindTests.swift
//  clearancekitTests
//

import Testing
import EndpointSecurity

@Suite("ESTamperEventKind")
struct ESTamperEventKindTests {
    @Test("the subscription is suspend-resume and signal")
    func subscriptionIsPinned() {
        #expect(ESTamperEventKind.subscribedEventTypes.map(\.rawValue) == [
            ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME.rawValue,
            ES_EVENT_TYPE_AUTH_SIGNAL.rawValue,
        ])
    }

    @Test("every subscribed event type has a handled kind")
    func everySubscribedEventTypeHasAKind() {
        let unhandled = ESTamperEventKind.subscribedEventTypes.filter { ESTamperEventKind(eventType: $0) == nil }

        #expect(unhandled.isEmpty)
    }

    @Test("an event type that the tamper client does not handle has no kind")
    func unhandledEventTypeHasNoKind() {
        #expect(ESTamperEventKind(eventType: ES_EVENT_TYPE_AUTH_OPEN) == nil)
    }
}
