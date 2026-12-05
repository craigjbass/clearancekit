//
//  SystemKeychainEpochRatchetStore.swift
//  opfilter
//
//  Keeps the epoch ratchet of each signed table in the System Keychain.
//

import Foundation
import Security

struct SystemKeychainEpochRatchetStore: EpochRatchetStore {
    private static let service = "\(XPCConstants.bundleIDPrefix).epoch-ratchet"

    private static let systemKeychain: SecKeychain? = {
        var kc: SecKeychain?
        // SecKeychainOpen is deprecated (macOS 10.10) but remains the only API
        // that accepts an explicit keychain path; matches PolicySigner.
        let status = SecKeychainOpen("/Library/Keychains/System.keychain", &kc)
        if status != errSecSuccess {
            NSLog("EpochRatchet: Could not open System Keychain (%d)", status)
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
            NSLog("EpochRatchet: SecItemCopyMatching failed for %@ (%d)", table, failure)
            return .unreadable(failure)
        case .found:
            break
        }
        guard let data = item as? Data, data.count == MemoryLayout<UInt64>.size else {
            NSLog("EpochRatchet: Stored epoch for %@ has an unexpected format", table)
            return .unreadable(errSecDecode)
        }
        return .found(data.withUnsafeBytes { raw -> UInt64 in
            UInt64(bigEndian: raw.load(as: UInt64.self))
        })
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
            NSLog("EpochRatchet: SecItemUpdate failed for %@ (%d)", table, updateStatus)
            return
        }

        guard let access = Self.makeDaemonOnlyAccess() else { return }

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
            NSLog("EpochRatchet: SecItemAdd failed for %@ (%d)", table, addStatus)
        }
    }

    private static func makeDaemonOnlyAccess() -> SecAccess? {
        var trustedApp: SecTrustedApplication?
        let appStatus = SecTrustedApplicationCreateFromPath(nil, &trustedApp)
        guard appStatus == errSecSuccess, let app = trustedApp else {
            NSLog("EpochRatchet: SecTrustedApplicationCreateFromPath failed (%d)", appStatus)
            return nil
        }
        var access: SecAccess?
        let accessStatus = SecAccessCreate(service as CFString, [app] as CFArray, &access)
        guard accessStatus == errSecSuccess, let result = access else {
            NSLog("EpochRatchet: SecAccessCreate failed (%d)", accessStatus)
            return nil
        }
        return result
    }
}
