//
//  ProcessListLoader.swift
//  clearancekit
//

import Foundation
import Combine

/// The state of a process list that the app reads from opfilter.
enum ProcessListState: Equatable {
    case loading
    case loaded([RunningProcessInfo])
    case failed(ServiceReadError)
}

/// Reads one process list from opfilter and publishes the result, so that a
/// view can tell a failed read from a list that is empty.
@MainActor
final class ProcessListLoader: ObservableObject {
    typealias Fetch = @MainActor () async throws(ServiceReadError) -> [RunningProcessInfo]

    @Published private(set) var state: ProcessListState = .loading

    private let fetch: Fetch

    init(fetch: @escaping Fetch) {
        self.fetch = fetch
    }

    func load() async {
        do throws(ServiceReadError) {
            state = .loaded(try await fetch())
        } catch {
            state = .failed(error)
        }
    }
}
