//
//  ESJailEventKindTests.swift
//  clearancekitTests
//

import Testing
import EndpointSecurity

@Suite("ESJailEventKind")
struct ESJailEventKindTests {
    @Test("the subscription is the lifecycle notifications and the file authorization events")
    func subscriptionIsPinned() {
        #expect(ESJailEventKind.subscribedEventTypes.map(\.rawValue) == [
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_EXIT,
            ES_EVENT_TYPE_AUTH_OPEN,
            ES_EVENT_TYPE_AUTH_RENAME,
            ES_EVENT_TYPE_AUTH_UNLINK,
            ES_EVENT_TYPE_AUTH_LINK,
            ES_EVENT_TYPE_AUTH_CREATE,
            ES_EVENT_TYPE_AUTH_TRUNCATE,
            ES_EVENT_TYPE_AUTH_COPYFILE,
            ES_EVENT_TYPE_AUTH_READDIR,
            ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
            ES_EVENT_TYPE_AUTH_CLONE,
        ].map(\.rawValue))
    }

    @Test("every subscribed event type has a handled kind")
    func everySubscribedEventTypeHasAKind() {
        let unhandled = ESJailEventKind.subscribedEventTypes.filter { ESJailEventKind(eventType: $0) == nil }

        #expect(unhandled.isEmpty)
    }

    @Test("lifecycle notifications map to their kind")
    func lifecycleNotificationsMapToTheirKind() {
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_NOTIFY_FORK) == .forkNotification)
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_NOTIFY_EXEC) == .execNotification)
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_NOTIFY_EXIT) == .exitNotification)
    }

    @Test("file authorization events map to their file operation")
    func fileAuthorizationEventsMapToTheirOperation() {
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_AUTH_OPEN) == .fileAuthorization(.open))
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_AUTH_CLONE) == .fileAuthorization(.clone))
    }

    @Test("an event type that the FAA client handles but the jail client does not has no kind")
    func faaOnlyEventTypeHasNoKind() {
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_AUTH_MOUNT) == nil)
        #expect(ESJailEventKind(eventType: ES_EVENT_TYPE_NOTIFY_WRITE) == nil)
    }
}
