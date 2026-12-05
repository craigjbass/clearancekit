//
//  ServiceReadFailureView.swift
//  clearancekit
//

import SwiftUI

/// Shows that a list could not be read from opfilter, with a button to try again.
struct ServiceReadFailureView: View {
    let failure: ServiceReadError
    let retry: () -> Void

    var body: some View {
        ContentUnavailableView {
            Label("Could Not Load", systemImage: "exclamationmark.triangle")
        } description: {
            Text(failure.localizedDescription)
        } actions: {
            Button("Try Again", action: retry)
        }
    }
}
