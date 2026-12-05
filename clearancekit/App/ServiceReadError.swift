//
//  ServiceReadError.swift
//  clearancekit
//

import Foundation

/// Why a read from opfilter did not return data.
enum ServiceReadError: LocalizedError, Equatable {
    case notConnected
    case transportFailure

    var errorDescription: String? {
        switch self {
        case .notConnected:
            return "ClearanceKit is not connected to its system extension, so it cannot show this list. Check that the system extension is running, then try again."
        case .transportFailure:
            return "The connection to the system extension failed before it sent this list. Try again in a moment."
        }
    }
}
