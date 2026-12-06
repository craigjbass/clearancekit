//
//  CELShadowMismatchBuffer.swift
//  opfilter
//

import os

final class CELShadowMismatchBuffer: @unchecked Sendable {
    static let defaultCapacity = 500

    private struct State {
        var slots: [CELShadowMismatch?]
        var oldestIndex = 0
        var count = 0
    }

    private let capacity: Int
    private let storage: OSAllocatedUnfairLock<State>

    init(capacity: Int = CELShadowMismatchBuffer.defaultCapacity) {
        precondition(capacity > 0)
        self.capacity = capacity
        self.storage = OSAllocatedUnfairLock(initialState: State(slots: Array(repeating: nil, count: capacity)))
    }

    func append(_ mismatch: CELShadowMismatch) {
        storage.withLock { state in
            let writeIndex = (state.oldestIndex + state.count) % capacity
            state.slots[writeIndex] = mismatch
            if state.count < capacity {
                state.count += 1
                return
            }
            state.oldestIndex = (state.oldestIndex + 1) % capacity
        }
    }

    func snapshot() -> [CELShadowMismatch] {
        storage.withLock { state in
            (0..<state.count).compactMap { offset in
                state.slots[(state.oldestIndex + offset) % capacity]
            }
        }
    }
}
