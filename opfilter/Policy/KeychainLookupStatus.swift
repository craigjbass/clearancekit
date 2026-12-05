//
//  KeychainLookupStatus.swift
//  opfilter
//
//  Classifies the status of a keychain lookup. Only errSecItemNotFound
//  means the item is absent; every other failure is reported as a failure.
//

import Foundation
import Security

enum KeychainLookupStatus: Equatable {
    case found
    case notFound
    case failed(OSStatus)

    init(_ status: OSStatus) {
        switch status {
        case errSecSuccess:      self = .found
        case errSecItemNotFound: self = .notFound
        default:                 self = .failed(status)
        }
    }
}
