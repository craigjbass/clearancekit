//
//  AclVersionReadFailureTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security

@Suite("AclVersionReadFailure")
struct AclVersionReadFailureTests {

    @Test("an item ACL that does not list this build reads as owned by another build")
    func aclWithoutThisBuildIsOwnedByAnotherBuild() {
        #expect(AclVersionReadFailure(lookupFailure: errSecInteractionNotAllowed) == .ownedByAnotherBuild(errSecInteractionNotAllowed))
        #expect(AclVersionReadFailure(lookupFailure: errSecAuthFailed) == .ownedByAnotherBuild(errSecAuthFailed))
    }

    @Test("any other lookup failure reads as unreadable")
    func otherLookupFailureIsUnreadable() {
        #expect(AclVersionReadFailure(lookupFailure: errSecNotAvailable) == .unreadable(errSecNotAvailable))
        #expect(AclVersionReadFailure(lookupFailure: errSecDecode) == .unreadable(errSecDecode))
        #expect(AclVersionReadFailure(lookupFailure: errSecIO) == .unreadable(errSecIO))
    }
}
