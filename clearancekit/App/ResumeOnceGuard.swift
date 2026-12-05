//
//  ResumeOnceGuard.swift
//  clearancekit
//

import os

/// Runs a body at most one time across threads.
///
/// An XPC call can report failure through the proxy error handler and also
/// through the reply block. A checked continuation must resume exactly once, so
/// both paths go through one guard.
nonisolated final class ResumeOnceGuard: Sendable {
    private let hasRun = OSAllocatedUnfairLock(initialState: false)

    func runOnce(_ body: () -> Void) {
        let isFirstCall = hasRun.withLock { alreadyRun in
            guard !alreadyRun else { return false }
            alreadyRun = true
            return true
        }
        guard isFirstCall else { return }
        body()
    }
}
