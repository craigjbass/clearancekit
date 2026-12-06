//
//  NavigationState.swift
//  clearancekit
//

import Foundation
import Combine

@MainActor
final class NavigationState: ObservableObject {
    @Published var selection: SidebarItem = .events
    @Published var highlightedEventID: UUID? = nil
    @Published var windowVisible = false
    @Published var quietListVisibility: QuietListVisibility = .hidden

    func navigate(toEventID eventID: UUID) {
        selection = .events
        highlightedEventID = eventID
    }

    var isEventsScreenActive: Bool {
        windowVisible && selection == .events
    }

    var isQuietEventStreamWanted: Bool {
        isEventsScreenActive && quietListVisibility == .shown
    }

    var isMetricsScreenActive: Bool {
        windowVisible && selection == .metrics
    }

    var isCELShadowScreenActive: Bool {
        windowVisible && selection == .celShadow
    }
}
