//
//  PolicySubject.swift
//  clearancekit
//

import os

// The ancestors and the responsible process come from the process tree. Each
// lookup runs only when a reader asks for the value, and at most one time.
// One lock guards all three lookups and is held while a lookup runs. One
// pipeline thread reads a subject, so the lock is not contended. A lookup
// closure that reads the same subject aborts the process, because
// os_unfair_lock is not recursive.
public final class PolicySubject: Sendable {
    private enum Lookup<Value: Sendable>: Sendable {
        case notLoaded(@Sendable () -> Value)
        case loaded(Value)

        mutating func value() -> Value {
            switch self {
            case .loaded(let value):
                return value
            case .notLoaded(let load):
                let value = load()
                self = .loaded(value)
                return value
            }
        }
    }

    private struct Lookups: Sendable {
        var ancestors: Lookup<[AncestorInfo]>
        var responsibleProcess: Lookup<ResponsibleProcess>
        var responsibleAncestors: Lookup<[AncestorInfo]>
    }

    public let process: ProcessFacts
    private let lookups: OSAllocatedUnfairLock<Lookups>

    public init(
        process: ProcessFacts,
        ancestors: @escaping @Sendable () -> [AncestorInfo],
        responsibleProcess: @escaping @Sendable () -> ResponsibleProcess,
        responsibleAncestors: @escaping @Sendable () -> [AncestorInfo]
    ) {
        self.process = process
        self.lookups = OSAllocatedUnfairLock(initialState: Lookups(
            ancestors: .notLoaded(ancestors),
            responsibleProcess: .notLoaded(responsibleProcess),
            responsibleAncestors: .notLoaded(responsibleAncestors)
        ))
    }

    public func loadAncestors() -> [AncestorInfo] {
        lookups.withLock { $0.ancestors.value() }
    }

    public func loadResponsibleProcess() -> ResponsibleProcess {
        lookups.withLock { $0.responsibleProcess.value() }
    }

    public func loadResponsibleAncestors() -> [AncestorInfo] {
        lookups.withLock { $0.responsibleAncestors.value() }
    }
}
