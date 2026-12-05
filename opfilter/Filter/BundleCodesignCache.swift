//
//  BundleCodesignCache.swift
//  opfilter
//

import Foundation
import Security
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "bundle-codesign-cache")

// MARK: - BundleSignatures

struct BundleSignatures {
    let teamID: String
    let expiry: Date
}

// MARK: - BundleCodesignCache

final class BundleCodesignCache: @unchecked Sendable {
    // An unsigned result is kept for a short time only, so a bundle that is
    // signed after its first read gets bundle protection soon after.
    static let unsignedResultTTL: TimeInterval = 5

    private enum CodesignState {
        case signed(BundleSignatures)
        case unsigned(expiry: Date)

        var expiry: Date {
            switch self {
            case .signed(let signatures): signatures.expiry
            case .unsigned(let expiry): expiry
            }
        }

        var signatures: BundleSignatures? {
            switch self {
            case .signed(let signatures): signatures
            case .unsigned: nil
            }
        }
    }

    private let ttl: TimeInterval
    private let currentTime: () -> Date
    private let executableEnumerator: (String) -> [String]
    private let signatureReader: (String) -> String?
    private let storage: OSAllocatedUnfairLock<[String: CodesignState]>

    init(
        ttl: TimeInterval = 60,
        currentTime: @escaping () -> Date,
        executableEnumerator: @escaping (String) -> [String],
        signatureReader: @escaping (String) -> String?
    ) {
        self.ttl = ttl
        self.currentTime = currentTime
        self.executableEnumerator = executableEnumerator
        self.signatureReader = signatureReader
        self.storage = OSAllocatedUnfairLock(initialState: [:])
    }

    /// Returns nil if bundle is unsigned (no signed executables found).
    func signatures(forBundlePath bundlePath: String) -> BundleSignatures? {
        let now = currentTime()
        if let cached = storage.withLock({ $0[bundlePath] }), cached.expiry > now {
            return cached.signatures
        }
        let fresh = loadState(for: bundlePath, now: now)
        storage.withLock { $0[bundlePath] = fresh }
        return fresh.signatures
    }

    /// Evicts cached entry so the next call re-reads from disk.
    func invalidate(bundlePath: String) {
        storage.withLock { $0.removeValue(forKey: bundlePath) }
    }

    // MARK: - Private

    private func loadState(for bundlePath: String, now: Date) -> CodesignState {
        for path in executableEnumerator(bundlePath) {
            if let teamID = signatureReader(path) {
                return .signed(BundleSignatures(teamID: teamID, expiry: now.addingTimeInterval(ttl)))
            }
        }
        return .unsigned(expiry: now.addingTimeInterval(Self.unsignedResultTTL))
    }

    // MARK: - Real implementations (defaults)

    static func enumerateExecutables(in bundlePath: String) -> [String] {
        var paths: [String] = []

        func addContents(of dir: String) {
            paths += directoryEntries(at: dir).map { dir + "/" + $0 }
        }

        func addMacOSContents(of containerPath: String) {
            addContents(of: containerPath + "/Contents/MacOS")
        }

        addMacOSContents(of: bundlePath)

        let xpcServices = bundlePath + "/Contents/XPCServices"
        for service in directoryEntries(at: xpcServices) {
            addMacOSContents(of: xpcServices + "/" + service)
        }

        addContents(of: bundlePath + "/Contents/Helpers")

        let loginItems = bundlePath + "/Contents/Library/LoginItems"
        for item in directoryEntries(at: loginItems) {
            addMacOSContents(of: loginItems + "/" + item)
        }

        return paths
    }

    // Most bundles have no XPCServices, Helpers or LoginItems folder, so a
    // missing folder has no entries. Any other failure is logged, because the
    // bundle can then look unsigned and get no bundle protection.
    private static func directoryEntries(at path: String) -> [String] {
        do {
            return try FileManager.default.contentsOfDirectory(atPath: path)
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return []
        } catch {
            logger.error("Cannot list bundle folder \(path, privacy: .private): \(String(describing: error), privacy: .private)")
            return []
        }
    }

    static func readTeamID(at executablePath: String) -> String? {
        var code: SecStaticCode?
        let url = URL(fileURLWithPath: executablePath)
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess,
              let code else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        return dict[kSecCodeInfoTeamIdentifier as String] as? String
    }
}
