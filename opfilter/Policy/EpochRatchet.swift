//
//  EpochRatchet.swift
//  opfilter
//
//  Replay-attack mitigation for the on-disk signed policy database.
//
//  Each signed table carries a monotonically-increasing epoch in its signed
//  payload. After every successful save, the latest epoch is also persisted
//  in the System Keychain under the same opfilter-only ACL used by
//  PolicySigner. On load, the disk epoch is compared against the keychain
//  epoch: a strictly-lower disk epoch indicates the table has been replaced
//  by an older legitimately-signed snapshot (replay) and is treated as
//  suspect.
//

import Foundation

protocol EpochRatchetStore: Sendable {
    func epoch(forTable table: String) -> StoredEpoch
    func setEpoch(_ epoch: UInt64, forTable table: String)
    func removeAllEpochs() throws(KeychainItemRemovalFailure)
}

enum StoredEpoch: Equatable {
    case found(UInt64)
    case notFound
    case unreadable(OSStatus)
}

enum RatchetVerdict: Equatable {
    case verified
    case replay
    case unverifiable
}

enum UnsignedTableVerdict: Equatable {
    case neverSaved
    case signatureRemoved
}

enum EpochRatchet {
    /// Pure decision function. A missing keychain epoch is treated as a one-time
    /// forgiveness case (fresh install, keychain wipe) — we do not have a
    /// trustworthy lower bound to enforce, so the verdict is `.verified` and the
    /// next save re-seeds the keychain. A keychain read that fails for any other
    /// reason gives no lower bound either, but it is not a known-empty keychain,
    /// so the table cannot be verified.
    static func verdict(diskEpoch: UInt64, storedEpoch: StoredEpoch) -> RatchetVerdict {
        switch storedEpoch {
        case .notFound:
            return .verified
        case .unreadable:
            return .unverifiable
        case .found(let keychainEpoch):
            return keychainEpoch > diskEpoch ? .replay : .verified
        }
    }

    static func nextEpoch(diskEpoch: UInt64, storedEpoch: StoredEpoch) -> UInt64 {
        switch storedEpoch {
        case .found(let keychainEpoch):
            return max(diskEpoch, keychainEpoch) &+ 1
        case .notFound, .unreadable:
            return diskEpoch &+ 1
        }
    }

    /// Every save writes the signature row and then the keychain epoch. A
    /// keychain epoch with no signature row on disk means the row was removed
    /// after a save, so the table cannot be trusted.
    static func unsignedTableVerdict(storedEpoch: StoredEpoch) -> UnsignedTableVerdict {
        switch storedEpoch {
        case .found:
            return .signatureRemoved
        case .notFound, .unreadable:
            return .neverSaved
        }
    }
}
