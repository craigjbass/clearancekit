//
//  SigningKeyMigration.swift
//  opfilter
//
//  The key-lifecycle operations that the signing-key ACL migration in
//  Database needs.
//

import Foundation
import Security

enum AclVersionReadFailure: Error, Equatable {
    /// The item ACL names the code signature of the build that created the
    /// item, and does not list the running build.
    case ownedByAnotherBuild(OSStatus)
    case unreadable(OSStatus)

    /// The legacy System Keychain reports an item ACL that does not list the
    /// running code (CSSMERR_CSP_NO_USER_INTERACTION) as one of these two
    /// statuses.
    init(lookupFailure status: OSStatus) {
        switch status {
        case errSecInteractionNotAllowed, errSecAuthFailed:
            self = .ownedByAnotherBuild(status)
        default:
            self = .unreadable(status)
        }
    }
}

protocol SigningKeyMigration {
    var currentAclVersion: Int { get }
    func recordedAclVersion() throws(AclVersionReadFailure) -> Int
    func rotateKey()
    func createKeyIfMissing() throws
    func recordCurrentAclVersion()
    /// Deletes both halves of the signing key. This build cannot sign with a
    /// key that another build owns.
    func removeSigningKey() throws(KeychainItemRemovalFailure)
    /// Deletes the ACL version item. An update of the item keeps the item
    /// ACL of the build that created it.
    func removeAclVersion() throws(KeychainItemRemovalFailure)
}
