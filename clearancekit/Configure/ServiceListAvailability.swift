//
//  ServiceListAvailability.swift
//  clearancekit
//

/// Whether a store has received its list from opfilter since the app started.
enum PushedListState: Equatable {
    case awaitingFirstPush
    case received
}

/// What a view that shows a list from opfilter can show: the list, a loading
/// state before the first push, or a message that opfilter is not connected.
/// This keeps an unknown list from showing as an empty list.
enum ServiceListAvailability: Equatable {
    case notConnected
    case loading
    case available

    init(isConnected: Bool, pushState: PushedListState) {
        guard isConnected else {
            self = .notConnected
            return
        }
        switch pushState {
        case .awaitingFirstPush: self = .loading
        case .received: self = .available
        }
    }
}
