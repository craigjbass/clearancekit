//
//  ESInboundEventKindTests.swift
//  clearancekitTests
//

import Testing
import EndpointSecurity

@Suite("ESInboundEventKind")
struct ESInboundEventKindTests {

    @Test("every subscribed event type has a handled kind")
    func everySubscribedEventTypeHasAKind() {
        let unhandled = ESInboundEventKind.subscribedEventTypes.filter { ESInboundEventKind(eventType: $0) == nil }

        #expect(unhandled.isEmpty)
    }

    @Test("the subscription holds each event type once")
    func subscriptionHoldsEachTypeOnce() {
        let types = ESInboundEventKind.subscribedEventTypes

        #expect(Set(types.map(\.rawValue)).count == types.count)
    }

    @Test("file authorization events map to their file operation")
    func fileAuthorizationEventsMapToTheirOperation() {
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_OPEN) == .fileAuthorization(.open))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_RENAME) == .fileAuthorization(.rename))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_UNLINK) == .fileAuthorization(.unlink))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_LINK) == .fileAuthorization(.link))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_CREATE) == .fileAuthorization(.create))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_TRUNCATE) == .fileAuthorization(.truncate))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_COPYFILE) == .fileAuthorization(.copyfile))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_READDIR) == .fileAuthorization(.readdir))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_EXCHANGEDATA) == .fileAuthorization(.exchangedata))
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_CLONE) == .fileAuthorization(.clone))
    }

    @Test("an event type that opfilter does not handle has no kind")
    func unhandledEventTypeHasNoKind() {
        #expect(ESInboundEventKind(eventType: ES_EVENT_TYPE_AUTH_SIGNAL) == nil)
    }
}
