//
//  TableSignatureService.swift
//  opfilter
//
//  Decides whether a signed policy table can be trusted, and seals a table
//  for a write. Each signature covers the canonical table content followed
//  by the big-endian epoch, and the epoch ratchet in the keychain gives the
//  lowest epoch that the disk may hold.
//

import Foundation

enum SignatureValidity: Equatable {
    case valid
    case invalid
}

protocol PolicySigningKey: Sendable {
    func sign(_ payload: Data) throws -> Data
    func validity(of signature: Data, for payload: Data) -> SignatureValidity
}

enum SignedWriteFailure: Error {
    case signingFailed(table: String, reason: String)
}

struct SignedTableSeal: Equatable {
    let signature: Data
    let epoch: UInt64
}

enum TableSignatureVerdict: Equatable {
    case verified
    case signatureMismatch
    case replay(storedEpoch: StoredEpoch)
    case ratchetUnreadable(StoredEpoch)
}

struct TableSignatureService: Sendable {
    private let signingKey: PolicySigningKey
    private let ratchetStore: EpochRatchetStore

    init(signingKey: PolicySigningKey, ratchetStore: EpochRatchetStore) {
        self.signingKey = signingKey
        self.ratchetStore = ratchetStore
    }

    func seal(table: String, content: Data, diskEpoch: UInt64) throws(SignedWriteFailure) -> SignedTableSeal {
        let epoch = EpochRatchet.nextEpoch(diskEpoch: diskEpoch, storedEpoch: ratchetStore.epoch(forTable: table))
        do {
            let signature = try signingKey.sign(Self.signedPayload(content: content, epoch: epoch))
            return SignedTableSeal(signature: signature, epoch: epoch)
        } catch {
            throw .signingFailed(table: table, reason: String(describing: error))
        }
    }

    /// Signatures written before migration 011 cover the content alone, and
    /// migration 011 gives them epoch 0. Such a signature is accepted so that
    /// an upgraded install still loads; the next save writes the epoch-bound
    /// format.
    func verdict(table: String, content: Data, signature: Data, diskEpoch: UInt64) -> TableSignatureVerdict {
        guard signatureMatches(content: content, signature: signature, diskEpoch: diskEpoch) else {
            return .signatureMismatch
        }
        let storedEpoch = ratchetStore.epoch(forTable: table)
        switch EpochRatchet.verdict(diskEpoch: diskEpoch, storedEpoch: storedEpoch) {
        case .verified:
            return .verified
        case .replay:
            return .replay(storedEpoch: storedEpoch)
        case .unverifiable:
            return .ratchetUnreadable(storedEpoch)
        }
    }

    func unsignedTableVerdict(table: String) -> UnsignedTableVerdict {
        EpochRatchet.unsignedTableVerdict(storedEpoch: ratchetStore.epoch(forTable: table))
    }

    func recordCommittedEpoch(_ epoch: UInt64, table: String) {
        ratchetStore.setEpoch(epoch, forTable: table)
    }

    /// Used when the keychain items belong to another opfilter build. The
    /// epochs of that build cannot be read, and an update keeps its ACL.
    func removeAllEpochs() throws(KeychainItemRemovalFailure) {
        try ratchetStore.removeAllEpochs()
    }

    /// Used by the signing-key ACL migration, which runs before any table
    /// has an epoch-bound signature.
    func legacySignatureValidity(content: Data, signature: Data) -> SignatureValidity {
        signingKey.validity(of: signature, for: content)
    }

    private func signatureMatches(content: Data, signature: Data, diskEpoch: UInt64) -> Bool {
        if signingKey.validity(of: signature, for: Self.signedPayload(content: content, epoch: diskEpoch)) == .valid {
            return true
        }
        guard diskEpoch == 0 else { return false }
        return signingKey.validity(of: signature, for: content) == .valid
    }

    static func signedPayload(content: Data, epoch: UInt64) -> Data {
        var payload = content
        var bigEndian = epoch.bigEndian
        withUnsafeBytes(of: &bigEndian) { raw in
            payload.append(contentsOf: raw)
        }
        return payload
    }
}
