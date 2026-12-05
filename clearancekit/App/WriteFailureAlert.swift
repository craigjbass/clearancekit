//
//  WriteFailureAlert.swift
//  clearancekit
//

import SwiftUI

extension View {
    /// Shows an alert for a write that failed authentication or that opfilter
    /// did not apply. The binding goes back to `nil` when the user dismisses it.
    func writeFailureAlert(_ failure: Binding<Error?>) -> some View {
        alert(PolicyServiceError.alertTitle(for: failure.wrappedValue), isPresented: Binding(
            get: { failure.wrappedValue != nil },
            set: { if !$0 { failure.wrappedValue = nil } }
        )) {
            Button("OK") { failure.wrappedValue = nil }
        } message: {
            if let shownFailure = failure.wrappedValue {
                Text(shownFailure.localizedDescription)
            }
        }
    }
}
