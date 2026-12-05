//
//  EpochRatchetTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security

@Suite("EpochRatchet.verdict")
struct EpochRatchetVerdictTests {

    @Test("absent keychain epoch is treated as one-time forgiveness (verified)")
    func absentKeychainEpochIsVerified() {
        #expect(EpochRatchet.verdict(diskEpoch: 0, storedEpoch: .notFound) == .verified)
        #expect(EpochRatchet.verdict(diskEpoch: 42, storedEpoch: .notFound) == .verified)
    }

    @Test("unreadable keychain epoch cannot be verified")
    func unreadableKeychainEpochIsUnverifiable() {
        #expect(EpochRatchet.verdict(diskEpoch: 42, storedEpoch: .unreadable(errSecInteractionNotAllowed)) == .unverifiable)
    }

    @Test("equal epochs are verified")
    func equalEpochsVerified() {
        #expect(EpochRatchet.verdict(diskEpoch: 7, storedEpoch: .found(7)) == .verified)
    }

    @Test("disk epoch ahead of keychain is verified (post-crash, pre-keychain-sync)")
    func diskAheadVerified() {
        #expect(EpochRatchet.verdict(diskEpoch: 8, storedEpoch: .found(7)) == .verified)
    }

    @Test("keychain epoch strictly greater than disk is replay")
    func keychainAheadIsReplay() {
        #expect(EpochRatchet.verdict(diskEpoch: 5, storedEpoch: .found(9)) == .replay)
        #expect(EpochRatchet.verdict(diskEpoch: 0, storedEpoch: .found(1)) == .replay)
    }
}

@Suite("EpochRatchet.nextEpoch")
struct EpochRatchetNextEpochTests {

    @Test("next epoch is one past the higher of disk and keychain")
    func nextEpochIsOnePastTheHigherEpoch() {
        #expect(EpochRatchet.nextEpoch(diskEpoch: 3, storedEpoch: .found(9)) == 10)
        #expect(EpochRatchet.nextEpoch(diskEpoch: 12, storedEpoch: .found(9)) == 13)
    }

    @Test("next epoch follows the disk epoch when the keychain has no epoch")
    func nextEpochFollowsDiskWhenKeychainEpochIsAbsent() {
        #expect(EpochRatchet.nextEpoch(diskEpoch: 4, storedEpoch: .notFound) == 5)
    }

    @Test("next epoch follows the disk epoch when the keychain epoch is unreadable")
    func nextEpochFollowsDiskWhenKeychainEpochIsUnreadable() {
        #expect(EpochRatchet.nextEpoch(diskEpoch: 4, storedEpoch: .unreadable(errSecInteractionNotAllowed)) == 5)
    }
}

@Suite("InMemoryEpochRatchetStore")
struct InMemoryEpochRatchetStoreTests {

    @Test("absent table returns nil")
    func absentTableReturnsNil() {
        let store = InMemoryEpochRatchetStore()
        #expect(store.epoch(forTable: "user_rules") == .notFound)
    }

    @Test("set then get round-trips per table")
    func setThenGetRoundTrips() {
        let store = InMemoryEpochRatchetStore()
        store.setEpoch(3, forTable: "user_rules")
        store.setEpoch(99, forTable: "feature_flags")
        #expect(store.epoch(forTable: "user_rules") == .found(3))
        #expect(store.epoch(forTable: "feature_flags") == .found(99))
    }

    @Test("set overwrites previous value")
    func setOverwrites() {
        let store = InMemoryEpochRatchetStore()
        store.setEpoch(1, forTable: "user_rules")
        store.setEpoch(2, forTable: "user_rules")
        #expect(store.epoch(forTable: "user_rules") == .found(2))
    }
}
