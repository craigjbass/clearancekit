//
//  ActiveJailedProcessesStore.swift
//  clearancekit
//
//  Holds the active jailed processes that opfilter reports, from one read on
//  connect and then from activeJailedProcessesUpdated pushes.
//

import Foundation
import Combine

/// How the app reads the active jailed processes from opfilter.
enum ActiveJailedProcessSource: Equatable {
    /// beginActiveJailedProcessStream: one read, then pushes.
    case stream
    /// fetchActiveJailedProcesses: one read, no pushes. Used when opfilter is not
    /// known to have the same build, because an opfilter that does not know the
    /// stream selector invalidates the connection when the selector arrives (ADR-A11).
    case fetch

    init(_ compatibility: ServiceBuildCompatibility) {
        switch compatibility {
        case .sameBuild: self = .stream
        case .unknown, .differentBuild: self = .fetch
        }
    }
}

@MainActor
final class ActiveJailedProcessesStore: ObservableObject {
    typealias Read = @MainActor () async throws(ServiceReadError) -> [RunningProcessInfo]

    @Published private(set) var state: ProcessListState = .loading

    private let beginStream: Read
    private let fetch: Read
    private var lastSource: ActiveJailedProcessSource = .fetch
    private var pushCount = 0

    init(beginStream: @escaping Read, fetch: @escaping Read) {
        self.beginStream = beginStream
        self.fetch = fetch
    }

    func load(from source: ActiveJailedProcessSource) async {
        lastSource = source
        let read: Read
        switch source {
        case .stream: read = beginStream
        case .fetch: read = fetch
        }
        let pushCountBeforeRead = pushCount
        do throws(ServiceReadError) {
            let processes = try await read()
            guard pushCount == pushCountBeforeRead else { return }
            state = .loaded(processes)
        } catch {
            state = .failed(error)
        }
    }

    func reload() async {
        await load(from: lastSource)
    }

    func receivedPush(_ processes: [RunningProcessInfo]) {
        pushCount += 1
        state = .loaded(processes)
    }

    func connectionLost() {
        state = .failed(.notConnected)
    }
}
