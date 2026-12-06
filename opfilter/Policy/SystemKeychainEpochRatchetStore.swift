//
//  SystemKeychainEpochRatchetStore.swift
//  opfilter
//
//  Keeps the epoch ratchet of each signed table in the System Keychain.
//

import Foundation
import os
import Security

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "epoch-ratchet")

struct SystemKeychainEpochRatchetStore: EpochRatchetStore {
    private static let service = "\(XPCConstants.bundleIDPrefix).epoch-ratchet"

    private static let systemKeychain: SecKeychain? = {
        var kc: SecKeychain?
        // SecKeychainOpen is deprecated (macOS 10.10) but remains the only API
        // that accepts an explicit keychain path; matches PolicySigner.
        let status = SecKeychainOpen("/Library/Keychains/System.keychain", &kc)
        if status != errSecSuccess {
            logger.error("EpochRatchet: Could not open System Keychain (\(status, privacy: .public))")
        }
        return kc
    }()

    init() {}

    func epoch(forTable table: String) -> StoredEpoch {
        var query: [CFString: Any] = [
            kSecClass:          kSecClassGenericPassword,
            kSecAttrService:    Self.service,
            kSecAttrAccount:    table,
            kSecReturnData:     true,
        ]
        if let kc = Self.systemKeychain { query[kSecUseKeychain] = kc; query[kSecMatchSearchList] = [kc] as CFArray }

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch KeychainLookupStatus(status) {
        case .notFound:
            return .notFound
        case .failed(let failure):
            logger.error("EpochRatchet: SecItemCopyMatching failed for \(table, privacy: .public) (\(failure, privacy: .public))")
            return .unreadable(failure)
        case .found:
            break
        }
        guard let data = item as? Data, data.count == MemoryLayout<UInt64>.size else {
            logger.error("EpochRatchet: Stored epoch for \(table, privacy: .public) has an unexpected format")
            return .unreadable(errSecDecode)
        }
        return .found(data.withUnsafeBytes { raw -> UInt64 in
            UInt64(bigEndian: raw.load(as: UInt64.self))
        })
    }

    func removeAllEpochs() throws(KeychainItemRemovalFailure) {
        var query: [CFString: Any] = [
            kSecClass:       kSecClassGenericPassword,
            kSecAttrService: Self.service,
        ]
        if let kc = Self.systemKeychain { query[kSecMatchSearchList] = [kc] as CFArray }
        let removedCount = try KeychainItemRemoval.systemKeychain.removeEveryItem(matching: query)
        logger.info("EpochRatchet: Removed \(removedCount, privacy: .public) epoch ratchet item(s)")
    }

    func setEpoch(_ epoch: UInt64, forTable table: String) {
        var bigEndian = epoch.bigEndian
        let data = Data(bytes: &bigEndian, count: MemoryLayout<UInt64>.size)

        var matchQuery: [CFString: Any] = [
            kSecClass:          kSecClassGenericPassword,
            kSecAttrService:    Self.service,
            kSecAttrAccount:    table,
        ]
        if let kc = Self.systemKeychain { matchQuery[kSecMatchSearchList] = [kc] as CFArray }

        let update: [CFString: Any] = [
            kSecValueData: data,
        ]
        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess { return }

        guard updateStatus == errSecItemNotFound else {
            logger.error("EpochRatchet: SecItemUpdate failed for \(table, privacy: .public) (\(updateStatus, privacy: .public))")
            return
        }

        let access: SecAccess
        do {
            access = try DaemonOnlyKeychainAccess.make(description: Self.service)
        } catch {
            logger.error("EpochRatchet: Could not build the opfilter-only keychain access for \(table, privacy: .public) (\(String(describing: error)))")
            return
        }

        var addQuery: [CFString: Any] = [
            kSecClass:          kSecClassGenericPassword,
            kSecAttrService:    Self.service,
            kSecAttrAccount:    table,
            kSecValueData:      data,
            kSecAttrAccess:     access,
        ]
        if let kc = Self.systemKeychain { addQuery[kSecUseKeychain] = kc }

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus != errSecSuccess {
            logger.error("EpochRatchet: SecItemAdd failed for \(table, privacy: .public) (\(addStatus, privacy: .public))")
        }
    }
}
