//
//  SigningKeyMigration.swift
//  opfilter
//
//  The key-lifecycle operations that the signing-key ACL migration in
//  Database needs.
//

import Foundation

enum AclVersionReadFailure: Error {
    case unreadable(OSStatus)
}

protocol SigningKeyMigration {
    var currentAclVersion: Int { get }
    func recordedAclVersion() throws(AclVersionReadFailure) -> Int
    func rotateKey()
    func createKeyIfMissing() throws
    func recordCurrentAclVersion()
}
