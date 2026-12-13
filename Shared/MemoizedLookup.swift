//
//  MemoizedLookup.swift
//  clearancekit
//

import os

// One pipeline thread reads a subject, so the lock is not contended. The lock
// keeps the type Sendable without `@unchecked`. The lock is held while the
// lookup runs, so a lookup runs one time only.
final class MemoizedLookup<Value: Sendable>: Sendable {
    private enum State: Sendable {
        case notLoaded(@Sendable () -> Value)
        case loaded(Value)
    }

    private let state: OSAllocatedUnfairLock<State>

    init(_ load: @escaping @Sendable () -> Value) {
        self.state = OSAllocatedUnfairLock(initialState: .notLoaded(load))
    }

    func value() -> Value {
        state.withLock { state in
            switch state {
            case .loaded(let value):
                return value
            case .notLoaded(let load):
                let value = load()
                state = .loaded(value)
                return value
            }
        }
    }
}
