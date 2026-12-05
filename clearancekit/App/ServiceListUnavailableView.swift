//
//  ServiceListUnavailableView.swift
//  clearancekit
//

import SwiftUI

/// Shows why a list from opfilter is not shown yet, in place of an empty list.
struct ServiceListUnavailableView: View {
    let reason: Reason

    enum Reason {
        case notConnected
        case loading
    }

    var body: some View {
        switch reason {
        case .notConnected:
            ContentUnavailableView(
                "Not Connected",
                systemImage: "bolt.horizontal.circle",
                description: Text("ClearanceKit is not connected to its system extension, so it cannot show this list. Check that the system extension is running.")
            )
        case .loading:
            ProgressView("Loading…")
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}
