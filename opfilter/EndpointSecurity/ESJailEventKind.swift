//
//  ESJailEventKind.swift
//  opfilter
//
//  The event types the jail ES client subscribes to, and the kind each one
//  is handled as. ESJailAdapter switches over the kind, so the compiler
//  checks that every kind has a handler.
//

import EndpointSecurity

enum ESJailEventKind: Equatable {
    case forkNotification
    case execNotification
    case exitNotification
    case fileAuthorization(FileOperation)

    static let subscribedEventTypes: [es_event_type_t] = [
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
    ]

    init?(eventType: es_event_type_t) {
        switch eventType {
        case ES_EVENT_TYPE_NOTIFY_FORK: self = .forkNotification
        case ES_EVENT_TYPE_NOTIFY_EXEC: self = .execNotification
        case ES_EVENT_TYPE_NOTIFY_EXIT: self = .exitNotification
        default:
            guard case .fileAuthorization(let operation) = ESInboundEventKind(eventType: eventType) else { return nil }
            self = .fileAuthorization(operation)
        }
    }
}
