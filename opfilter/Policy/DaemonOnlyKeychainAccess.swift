//
//  DaemonOnlyKeychainAccess.swift
//  opfilter
//
//  Builds the keychain access object that lists only the running opfilter
//  binary as a trusted application.
//

import Foundation
import Security

enum DaemonOnlyKeychainAccessFailure: Error {
    case trustedApplicationUnavailable(OSStatus)
    case accessUnavailable(OSStatus)
}

enum DaemonOnlyKeychainAccess {
    /// Passing `nil` to `SecTrustedApplicationCreateFromPath` was observed to
    /// produce an empty trusted-apps list when called from a system
    /// extension; the explicit path forces the API to bind to the running
    /// binary's CDHash.
    static func make(description: String) throws(DaemonOnlyKeychainAccessFailure) -> SecAccess {
        var trustedApp: SecTrustedApplication?
        let appStatus = SecTrustedApplicationCreateFromPath(currentExecutablePath(), &trustedApp)
        guard appStatus == errSecSuccess, let app = trustedApp else {
            throw .trustedApplicationUnavailable(appStatus)
        }

        var access: SecAccess?
        let accessStatus = SecAccessCreate(description as CFString, [app] as CFArray, &access)
        guard accessStatus == errSecSuccess, let result = access else {
            throw .accessUnavailable(accessStatus)
        }
        return result
    }

    private static func currentExecutablePath() -> String {
        var size: UInt32 = 0
        _ = _NSGetExecutablePath(nil, &size)
        var buffer = [CChar](repeating: 0, count: Int(size))
        let status = _NSGetExecutablePath(&buffer, &size)
        guard status == 0 else {
            fatalError("DaemonOnlyKeychainAccess: _NSGetExecutablePath failed (\(status)) — cannot bind keychain ACL to opfilter")
        }
        return String(cString: buffer)
    }
}
