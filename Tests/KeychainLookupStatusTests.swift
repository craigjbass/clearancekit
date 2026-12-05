//
//  KeychainLookupStatusTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security

@Suite("KeychainLookupStatus")
struct KeychainLookupStatusTests {

    @Test("errSecSuccess means the item was found")
    func successIsFound() {
        #expect(KeychainLookupStatus(errSecSuccess) == .found)
    }

    @Test("errSecItemNotFound means the item is absent")
    func itemNotFoundIsAbsent() {
        #expect(KeychainLookupStatus(errSecItemNotFound) == .notFound)
    }

    @Test("any other status is a failure that carries the status")
    func otherStatusIsFailure() {
        #expect(KeychainLookupStatus(errSecInteractionNotAllowed) == .failed(errSecInteractionNotAllowed))
        #expect(KeychainLookupStatus(errSecAuthFailed) == .failed(errSecAuthFailed))
    }
}
