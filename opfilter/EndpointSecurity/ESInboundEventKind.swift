//
//  ESInboundEventKind.swift
//  opfilter
//
//  The event types the FAA ES client subscribes to, and the kind each one
//  is handled as. ESInboundAdapter switches over the kind, so the compiler
//  checks that every kind has a handler.
//

import EndpointSecurity

enum ESInboundEventKind: Equatable {
    case mountAuthorization
    case mountNotification
    case writeNotification
    case execNotification
    case forkNotification
    case exitNotification
    case fileAuthorization(FileOperation)

    static let subscribedEventTypes: [es_event_type_t] = [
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
        ES_EVENT_TYPE_NOTIFY_FORK,
        ES_EVENT_TYPE_NOTIFY_EXEC,
        ES_EVENT_TYPE_NOTIFY_EXIT,
        ES_EVENT_TYPE_NOTIFY_WRITE,
        ES_EVENT_TYPE_AUTH_MOUNT,
        ES_EVENT_TYPE_NOTIFY_MOUNT,
    ]

    init?(eventType: es_event_type_t) {
        switch eventType {
        case ES_EVENT_TYPE_AUTH_MOUNT:        self = .mountAuthorization
        case ES_EVENT_TYPE_NOTIFY_MOUNT:      self = .mountNotification
        case ES_EVENT_TYPE_NOTIFY_WRITE:      self = .writeNotification
        case ES_EVENT_TYPE_NOTIFY_EXEC:       self = .execNotification
        case ES_EVENT_TYPE_NOTIFY_FORK:       self = .forkNotification
        case ES_EVENT_TYPE_NOTIFY_EXIT:       self = .exitNotification
        case ES_EVENT_TYPE_AUTH_OPEN:         self = .fileAuthorization(.open)
        case ES_EVENT_TYPE_AUTH_RENAME:       self = .fileAuthorization(.rename)
        case ES_EVENT_TYPE_AUTH_UNLINK:       self = .fileAuthorization(.unlink)
        case ES_EVENT_TYPE_AUTH_LINK:         self = .fileAuthorization(.link)
        case ES_EVENT_TYPE_AUTH_CREATE:       self = .fileAuthorization(.create)
        case ES_EVENT_TYPE_AUTH_TRUNCATE:     self = .fileAuthorization(.truncate)
        case ES_EVENT_TYPE_AUTH_COPYFILE:     self = .fileAuthorization(.copyfile)
        case ES_EVENT_TYPE_AUTH_READDIR:      self = .fileAuthorization(.readdir)
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA: self = .fileAuthorization(.exchangedata)
        case ES_EVENT_TYPE_AUTH_CLONE:        self = .fileAuthorization(.clone)
        default:                              return nil
        }
    }
}
