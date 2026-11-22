//
//  KeychainItemRemovalTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security

/// Holds items by service name. A delete removes one item whose service
/// matches the query, like `SecItemDelete` on the legacy System Keychain
/// when duplicates exist.
private final class FakeKeychain {
    private(set) var services: [String]
    private var failingStatus: OSStatus?
    private var deletionsBeforeFailure = 0

    init(services: [String]) {
        self.services = services
    }

    func failDelete(with status: OSStatus, afterDeletions count: Int) {
        failingStatus = status
        deletionsBeforeFailure = count
    }

    func delete(_ query: CFDictionary) -> OSStatus {
        let attributes = query as NSDictionary
        guard let service = attributes[kSecAttrService as String] as? String else {
            Issue.record("FakeKeychain: the query has no service")
            return errSecParam
        }
        if let failingStatus {
            guard deletionsBeforeFailure > 0 else { return failingStatus }
            deletionsBeforeFailure -= 1
        }
        guard let index = services.firstIndex(of: service) else { return errSecItemNotFound }
        services.remove(at: index)
        return errSecSuccess
    }
}

private func query(service: String) -> [CFString: Any] {
    [kSecClass: kSecClassGenericPassword, kSecAttrService: service]
}

@Suite("KeychainItemRemoval")
struct KeychainItemRemovalTests {

    @Test("removes every matching item and leaves the other items")
    func removesEveryMatchingItem() throws {
        let keychain = FakeKeychain(services: ["epoch", "other", "epoch", "epoch"])
        let removal = KeychainItemRemoval(deleteItem: keychain.delete)

        let removedCount = try removal.removeEveryItem(matching: query(service: "epoch"))

        #expect(removedCount == 3)
        #expect(keychain.services == ["other"])
    }

    @Test("no matching item is not a failure")
    func noMatchingItemIsNotAFailure() throws {
        let keychain = FakeKeychain(services: ["other"])
        let removal = KeychainItemRemoval(deleteItem: keychain.delete)

        let removedCount = try removal.removeEveryItem(matching: query(service: "epoch"))

        #expect(removedCount == 0)
        #expect(keychain.services == ["other"])
    }

    @Test("a delete that fails reports its status")
    func failedDeleteReportsItsStatus() {
        let keychain = FakeKeychain(services: ["epoch", "epoch"])
        keychain.failDelete(with: errSecAuthFailed, afterDeletions: 1)
        let removal = KeychainItemRemoval(deleteItem: keychain.delete)

        #expect(throws: KeychainItemRemovalFailure.deleteFailed(errSecAuthFailed)) {
            try removal.removeEveryItem(matching: query(service: "epoch"))
        }
        #expect(keychain.services == ["epoch"])
    }

    @Test("a delete that never runs out of items stops at the limit")
    func deleteThatNeverRunsOutStops() {
        var deleteCount = 0
        let removal = KeychainItemRemoval(deleteItem: { _ in
            deleteCount += 1
            return errSecSuccess
        })

        #expect(throws: KeychainItemRemovalFailure.itemsRemainAfterMaximumDeletions(1_000)) {
            try removal.removeEveryItem(matching: query(service: "epoch"))
        }
        #expect(deleteCount == 1_000)
    }
}
