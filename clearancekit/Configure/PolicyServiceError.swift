//
//  PolicyServiceError.swift
//  clearancekit
//

import Foundation

/// Why a write to opfilter did not apply.
enum PolicyServiceError: LocalizedError, Equatable {
    case notConnected
    case encodingFailed
    case rejectedByService
    case transportFailure
    case serviceBuildNotConfirmed

    var errorDescription: String? {
        switch self {
        case .notConnected:
            return "ClearanceKit is not connected to its system extension, so the change was not saved. Check that the system extension is running, then try again."
        case .encodingFailed:
            return "ClearanceKit could not prepare the change to send to its system extension, so the change was not saved."
        case .rejectedByService:
            return "The system extension did not accept the change. The item may already exist, or the system extension may still be starting. Try again in a moment."
        case .transportFailure:
            return "The connection to the system extension failed before it confirmed the change. The change may not be saved. Check the list, then try again."
        case .serviceBuildNotConfirmed:
            return "ClearanceKit could not confirm that its system extension is the same version as this app, so the change was not sent. Update or reactivate the system extension, then try again."
        }
    }

    /// The title of the alert that shows a failed write. Authentication errors
    /// keep the existing "Authentication Failed" title.
    static func alertTitle(for error: Error?) -> String {
        guard error is PolicyServiceError else { return "Authentication Failed" }
        return "Change Not Saved"
    }
}
