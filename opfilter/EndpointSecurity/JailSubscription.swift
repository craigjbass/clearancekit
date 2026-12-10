//
//  JailSubscription.swift
//  opfilter
//
//  Decides when the jail ES client subscribes to events: only while at least
//  one jail rule exists.
//

enum JailSubscriptionChange: Equatable {
    case subscribe
    case unsubscribe
    case unchanged
}

struct JailSubscription {
    private enum State {
        case subscribed
        case unsubscribed
    }

    private var state: State = .unsubscribed

    mutating func change(for rules: [JailRule]) -> JailSubscriptionChange {
        switch (state, rules.isEmpty) {
        case (.unsubscribed, false):
            state = .subscribed
            return .subscribe
        case (.subscribed, true):
            state = .unsubscribed
            return .unsubscribe
        case (.unsubscribed, true), (.subscribed, false):
            return .unchanged
        }
    }
}
