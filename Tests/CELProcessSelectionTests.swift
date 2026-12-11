//
//  CELProcessSelectionTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// The cache gate caches a decision for a process only when no rule can read
// `responsible` for it. A selection that misses a member process lets a
// decision that depends on `responsible` be cached.
@Suite("CEL process selection")
struct CELProcessSelectionTests {
    private static let member = CELProcessFacts(
        path: "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
        teamID: "apple",
        signingID: "com.apple.WebKit.Networking"
    )
    private static let nonMember = CELProcessFacts(
        path: "/Applications/Other.app/Contents/MacOS/Other",
        teamID: "OTHERTEAM1",
        signingID: "com.example.other"
    )

    @Test("a team ID set selects a process with that team ID and no other process")
    func teamIDSetMembership() throws {
        let selection = try #require(CELProcessSelection.empty.adding(["apple"], of: .teamID))

        #expect(selection.teamIDs == ["apple"])
        #expect(selection.paths.isEmpty && selection.signingIDs.isEmpty && selection.signatures.isEmpty)
        #expect(selection.matches(Self.member))
        #expect(!selection.matches(Self.nonMember))
    }

    @Test("a signing ID set selects a process with that signing ID and no other process")
    func signingIDSetMembership() throws {
        let selection = try #require(CELProcessSelection.empty.adding(["com.apple.WebKit.Networking"], of: .signingID))

        #expect(selection.signingIDs == ["com.apple.WebKit.Networking"])
        #expect(selection.paths.isEmpty && selection.teamIDs.isEmpty && selection.signatures.isEmpty)
        #expect(selection.matches(Self.member))
        #expect(!selection.matches(Self.nonMember))
    }

    @Test("a path set selects a process at that path and no other process")
    func pathSetMembership() throws {
        let selection = try #require(CELProcessSelection.empty.adding([Self.member.path], of: .path))

        #expect(selection.paths == [Self.member.path])
        #expect(selection.teamIDs.isEmpty && selection.signingIDs.isEmpty && selection.signatures.isEmpty)
        #expect(selection.matches(Self.member))
        #expect(!selection.matches(Self.nonMember))
    }

    @Test("a signature set selects a process by team ID and signing ID together")
    func signatureSetMembership() throws {
        let selection = try #require(CELProcessSelection.empty.adding(["apple:com.apple.WebKit.Networking"], of: .signature))
        let sameSigningIDOtherTeam = CELProcessFacts(path: Self.nonMember.path, teamID: "OTHERTEAM1", signingID: "com.apple.WebKit.Networking")

        #expect(selection.signatures == ["apple:com.apple.WebKit.Networking"])
        #expect(selection.matches(Self.member))
        #expect(!selection.matches(sameSigningIDOtherTeam))
        #expect(!selection.matches(Self.nonMember))
    }

    @Test("adding to one set keeps the values of the other sets")
    func addingKeepsOtherSets() throws {
        let selection = try #require(
            CELProcessSelection.empty
                .adding(["/usr/bin/one"], of: .path)?
                .adding(["TEAMONE001"], of: .teamID)?
                .adding(["com.example.one"], of: .signingID)
        )

        #expect(selection.paths == ["/usr/bin/one"])
        #expect(selection.teamIDs == ["TEAMONE001"])
        #expect(selection.signingIDs == ["com.example.one"])
        #expect(selection.signatures.isEmpty)
        #expect(!selection.matches(Self.nonMember))
    }

    @Test("adding values of the ancestors field gives no selection")
    func ancestorsGiveNoSelection() {
        #expect(CELProcessSelection.empty.adding(["/usr/bin/one"], of: .ancestors) == nil)
    }

    @Test("the empty selection selects no process")
    func emptySelectsNothing() {
        #expect(!CELProcessSelection.empty.matches(Self.member))
    }
}
