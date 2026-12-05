//
//  ESTamperEventKind.swift
//  opfilter
//
//  The event types the tamper resistance ES client subscribes to, and the
//  kind each one is handled as. ESTamperResistanceAdapter switches over the
//  kind, so the compiler checks that every kind has a handler.
//

import EndpointSecurity

enum ESTamperEventKind: Equatable {
    case suspendResume
    case signal

    static let subscribedEventTypes: [es_event_type_t] = [
        ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME,
        ES_EVENT_TYPE_AUTH_SIGNAL,
    ]

    init?(eventType: es_event_type_t) {
        switch eventType {
        case ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME: self = .suspendResume
        case ES_EVENT_TYPE_AUTH_SIGNAL:              self = .signal
        default:                                     return nil
        }
    }

    var logName: String {
        switch self {
        case .suspendResume: return "proc_suspend_resume"
        case .signal:        return "signal"
        }
    }
}
