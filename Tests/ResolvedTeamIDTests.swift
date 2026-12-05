//
//  ResolvedTeamIDTests.swift
//  clearancekitTests
//

import Testing

@Suite("resolvedTeamID")
struct ResolvedTeamIDTests {
    @Test("a platform binary resolves to the Apple team ID")
    func platformBinaryResolvesToApple() {
        #expect(resolvedTeamID(rawTeamID: "", platformStatus: .platformBinary) == appleTeamID)
    }

    @Test("a binary that is not a platform binary keeps its raw team ID")
    func nonPlatformBinaryKeepsRawTeamID() {
        #expect(resolvedTeamID(rawTeamID: "ABCDE12345", platformStatus: .notPlatformBinary) == "ABCDE12345")
    }

    @Test("a binary that is not a platform binary cannot claim the Apple team ID")
    func nonPlatformBinaryCannotClaimAppleTeamID() {
        #expect(resolvedTeamID(rawTeamID: appleTeamID, platformStatus: .notPlatformBinary) == "")
    }
}
