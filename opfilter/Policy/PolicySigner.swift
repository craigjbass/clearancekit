//
//  PolicySigner.swift
//  opfilter
//
//  Signs and verifies the on-disk policy JSON using an EC-P256 key.
//
//  Requirements:
//    - ACL locked down to the opfilter process only
//    - Stored in the System Keychain
//
//  Secure Enclave is not accessible from system-level processes. The SE is
//  accessed via com.apple.ctkd.token-client, a per-user LaunchAgent —
//  system extensions run in the system context and cannot reach it.
//
//  Implementation: software EC-P256 key in the System Keychain with a
//  SecAccess ACL restricting usage to opfilter. The SecKeychain APIs are
//  deprecated but remain the only reliable keychain for root processes;
//  the data-protection keychain is per-user and unsuitable here.
//

import Foundation
import os
import Security

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "policy-signer")

/// Legacy marker files used by earlier opfilter builds to track ACL-migration
/// state on disk. They are now ignored — the keychain version counter is the
/// sole trust anchor — but we still clean them up on first v3 boot to avoid
/// leaving stale state in /Library/Application Support/clearancekit.
private let legacyAclMarkers: [URL] = [
    URL(fileURLWithPath: "/Library/Application Support/clearancekit/.key-acl-v2"),
    URL(fileURLWithPath: "/Library/Application Support/clearancekit/.key-acl-v3"),
]

struct PolicySigner: PolicySigningKey, SigningKeyMigration {
    private static let keyTag    = Data("\(XPCConstants.bundleIDPrefix).policy-signing-key".utf8)
    private static let keyLabel  = "clearancekit policy signing key"
    private static let algorithm = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256

    /// Generic-password keychain item that records which ACL-migration version
    /// has run. Trust anchor for skipping the marker-file path on subsequent
    /// boots: once written with a proper ACL it can only be modified by
    /// opfilter, so an attacker cannot force re-migration by deleting the
    /// marker file alone.
    private static let aclVersionService = "\(XPCConstants.bundleIDPrefix).acl-version"
    private static let aclVersionAccount = "policy-signing-key"
    /// Bumped to 4 because the v3 migration used a two-step
    /// `SecKeyCreateRandomKey` + `SecItemAdd(kSecAttrAccess:)` flow, and
    /// `kSecAttrAccess` is silently ignored for `kSecClassKey` items added
    /// that way — the persisted key ended up with an unrestricted ACL.
    /// v4 creates and persists the key in a single `SecKeyCreateRandomKey`
    /// call with `kSecAttrIsPermanent:true` and `kSecAttrAccess` in the
    /// same attrs dict, which does correctly bind the ACL.
    private static let currentAclMigrationVersion = 4

    /// Reference to the System Keychain, used for software-backed keys only.
    ///
    /// `SecKeychainOpen` is deprecated since macOS 10.10 but remains the only API that
    /// accepts an explicit keychain path. `SecItemCopyMatching` does not accept a path, so
    /// the legacy API is required here; the deprecation warning is accepted as known noise.
    private static let systemKeychain: SecKeychain? = {
        var kc: SecKeychain?
        // SecKeychainOpen is deprecated (macOS 10.10) but has no modern replacement for
        // explicit keychain paths; the warning is expected and intentional.
        let status = SecKeychainOpen("/Library/Keychains/System.keychain", &kc)
        if status != errSecSuccess {
            logger.error("PolicySigner: Could not open System Keychain (\(status, privacy: .public))")
        }
        return kc
    }()

    init() {}

    // MARK: - PolicySigningKey

    func sign(_ data: Data) throws -> Data {
        let key = try Self.loadOrCreateKey()
        var cfError: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, Self.algorithm, data as CFData, &cfError) else {
            throw cfError!.takeRetainedValue()
        }
        return sig as Data
    }

    func validity(of signature: Data, for data: Data) -> SignatureValidity {
        do {
            try verify(data, signature: signature)
            return .valid
        } catch {
            logger.warning("PolicySigner: Signature did not verify — \(String(describing: error))")
            return .invalid
        }
    }

    /// Throws if the signature does not match the data.
    private func verify(_ data: Data, signature: Data) throws {
        let key = try Self.loadOrCreateKey()
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw PolicySignerError.publicKeyUnavailable
        }
        var cfError: Unmanaged<CFError>?
        guard SecKeyVerifySignature(
            publicKey, Self.algorithm,
            data as CFData, signature as CFData,
            &cfError
        ) else {
            throw cfError?.takeRetainedValue() ?? PolicySignerError.verificationFailed
        }
    }

    // MARK: - SigningKeyMigration

    var currentAclVersion: Int { Self.currentAclMigrationVersion }

    func recordedAclVersion() throws(AclVersionReadFailure) -> Int { try Self.readAclMigrationVersion() }

    func createKeyIfMissing() throws {
        _ = try Self.loadOrCreateKey()
    }

    func recordCurrentAclVersion() {
        for marker in legacyAclMarkers { try? FileManager.default.removeItem(at: marker) }
        Self.writeAclMigrationVersion(Self.currentAclMigrationVersion)
    }

    // MARK: - Key lifecycle

    private static func loadOrCreateKey() throws -> SecKey {
        do {
            return try loadKey()
        } catch PolicySignerError.keyNotFound(errSecItemNotFound) {
            return try createSoftwareKey()
        }
    }

    /// Forces the next call to `loadOrCreateKey` to mint a fresh key by
    /// deleting any existing one. Used only by `migrateAclIfNeeded` after the
    /// caller has already captured everything they want to re-sign under the
    /// new key.
    func rotateKey() {
        do {
            try Self.deleteSigningKeyPair()
            logger.info("PolicySigner: Rotated System Keychain key")
        } catch {
            logger.error("PolicySigner: Could not delete the signing key during rotateKey (\(String(describing: error), privacy: .public))")
        }
    }

    func removeSigningKey() throws(KeychainItemRemovalFailure) {
        try Self.deleteSigningKeyPair()
    }

    func removeAclVersion() throws(KeychainItemRemovalFailure) {
        var versionQuery: [CFString: Any] = [
            kSecClass:       kSecClassGenericPassword,
            kSecAttrService: Self.aclVersionService,
            kSecAttrAccount: Self.aclVersionAccount,
        ]
        if let kc = Self.systemKeychain { versionQuery[kSecMatchSearchList] = [kc] as CFArray }
        let removedCount = try KeychainItemRemoval.systemKeychain.removeEveryItem(matching: versionQuery)
        logger.info("PolicySigner: Removed \(removedCount, privacy: .public) ACL migration version item(s)")
    }

    /// Deletes the private and the public half of the signing key. Earlier
    /// rotations deleted only the private half and left the public half.
    private static func deleteSigningKeyPair() throws(KeychainItemRemovalFailure) {
        var query: [CFString: Any] = [
            kSecClass:              kSecClassKey,
            kSecAttrApplicationTag: keyTag,
        ]
        if let kc = systemKeychain { query[kSecUseKeychain] = kc }
        let removedCount = try KeychainItemRemoval.systemKeychain.removeEveryItem(matching: query)
        logger.info("PolicySigner: Removed \(removedCount, privacy: .public) signing key item(s)")
    }

    private static func loadKey() throws -> SecKey {
        var query: [CFString: Any] = [
            kSecClass:              kSecClassKey,
            kSecAttrApplicationTag: keyTag,
            kSecAttrKeyType:        kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass:       kSecAttrKeyClassPrivate,
            kSecReturnRef:          true,
        ]
        if let kc = systemKeychain { query[kSecUseKeychain] = kc }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let key = item else {
            throw PolicySignerError.keyNotFound(status)
        }
        return (key as! SecKey)
    }

    /// Software-backed key stored in the System Keychain with an opfilter-only
    /// ACL. The key is created and persisted in a single `SecKeyCreateRandomKey`
    /// call: passing `kSecAttrIsPermanent: true` plus `kSecAttrAccess` and
    /// `kSecUseKeychain` together binds the access at storage time. The
    /// previously-used two-step `SecKeyCreateRandomKey` + `SecItemAdd` flow
    /// silently produced an unrestricted ACL because `kSecAttrAccess` on
    /// `SecItemAdd(kSecValueRef:)` is observed to be ignored for
    /// `kSecClassKey` items in the legacy System.keychain.
    private static func createSoftwareKey() throws -> SecKey {
        let access = try makeDaemonOnlyAccess()

        var attrs: [CFString: Any] = [
            kSecAttrKeyType:        kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits:  256,
            kSecAttrIsPermanent:    true,
            kSecAttrApplicationTag: keyTag,
            kSecAttrLabel:          keyLabel,
            kSecAttrAccess:         access,
        ]
        if let kc = systemKeychain { attrs[kSecUseKeychain] = kc }

        var cfError: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfError) else {
            throw cfError!.takeRetainedValue()
        }
        logger.info("PolicySigner: Created and stored software key in System Keychain with opfilter-only ACL")
        return key
    }

    private static func makeDaemonOnlyAccess() throws -> SecAccess {
        do {
            return try DaemonOnlyKeychainAccess.make(description: keyLabel)
        } catch {
            logger.error("PolicySigner: Could not build the opfilter-only keychain access (\(String(describing: error)))")
            throw PolicySignerError.aclCreationFailed
        }
    }

    // MARK: - ACL migration version counter

    private static func readAclMigrationVersion() throws(AclVersionReadFailure) -> Int {
        var query: [CFString: Any] = [
            kSecClass:          kSecClassGenericPassword,
            kSecAttrService:    aclVersionService,
            kSecAttrAccount:    aclVersionAccount,
            kSecReturnData:     true,
        ]
        if let kc = systemKeychain { query[kSecMatchSearchList] = [kc] as CFArray }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch KeychainLookupStatus(status) {
        case .notFound:
            return 0
        case .failed(let failure):
            throw AclVersionReadFailure(lookupFailure: failure)
        case .found:
            break
        }
        guard let data = item as? Data,
              let text = String(data: data, encoding: .utf8),
              let version = Int(text) else {
            throw .unreadable(errSecDecode)
        }
        return version
    }

    private static func writeAclMigrationVersion(_ version: Int) {
        let data = Data(String(version).utf8)

        var matchQuery: [CFString: Any] = [
            kSecClass:          kSecClassGenericPassword,
            kSecAttrService:    aclVersionService,
            kSecAttrAccount:    aclVersionAccount,
        ]
        if let kc = systemKeychain { matchQuery[kSecMatchSearchList] = [kc] as CFArray }

        let update: [CFString: Any] = [kSecValueData: data]
        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess {
            logger.info("PolicySigner: Updated ACL migration version to \(version, privacy: .public) in System Keychain")
            return
        }
        guard updateStatus == errSecItemNotFound else {
            logger.error("PolicySigner: SecItemUpdate failed for ACL version counter (\(updateStatus, privacy: .public))")
            return
        }

        guard let access = try? makeDaemonOnlyAccess() else {
            logger.error("PolicySigner: Could not build ACL for migration version counter")
            return
        }

        var addQuery: [CFString: Any] = [
            kSecClass:          kSecClassGenericPassword,
            kSecAttrService:    aclVersionService,
            kSecAttrAccount:    aclVersionAccount,
            kSecValueData:      data,
            kSecAttrAccess:     access,
        ]
        if let kc = systemKeychain { addQuery[kSecUseKeychain] = kc }

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            logger.info("PolicySigner: Wrote ACL migration version=\(version, privacy: .public) to System Keychain with opfilter-only ACL")
        } else {
            logger.error("PolicySigner: SecItemAdd failed for ACL version counter (\(addStatus, privacy: .public))")
        }
    }
}

// MARK: - PolicySignerError

enum PolicySignerError: Error {
    case keyNotFound(OSStatus)
    case keyStoreFailed(OSStatus)
    case publicKeyUnavailable
    case aclCreationFailed
    case verificationFailed
}
