//
//  MCPQuietListChangeTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private let indexerHostSigningID = "com.apple.FileDerivativeService.LegacyImporterHost.LegacyImporterHost"

private let userEntry = QuietListEntry(
    id: UUID(uuidString: "75D944A4-AE96-4CDC-95B9-AB7E384585CD")!,
    signingID: "",
    processPath: "/usr/local/bin/scanner",
    platformBinary: false,
    teamID: ""
)

@Suite("MCP quiet list changes")
struct MCPQuietListChangeTests {

    // MARK: - add_quiet_entry

    @Test("an Apple signature quiets the signing ID as a platform binary")
    func appleSignatureQuietsPlatformBinary() throws {
        let entry = try quietListEntryForMCPAdd(
            signature: ProcessSignature(teamID: appleTeamID, signingID: indexerHostSigningID),
            processPath: nil,
            existingEntries: []
        )

        #expect(entry.matchCriteria == ProcessMatchCriteria(signingID: indexerHostSigningID, processPath: "", platformBinary: true, teamID: ""))
    }

    @Test("a third-party signature quiets the signing ID for that team only")
    func teamSignatureQuietsTeam() throws {
        let entry = try quietListEntryForMCPAdd(
            signature: ProcessSignature(teamID: "3Z75QZGN66", signingID: "net.sourceforge.grandperspectiv"),
            processPath: nil,
            existingEntries: []
        )

        #expect(entry.matchCriteria == ProcessMatchCriteria(signingID: "net.sourceforge.grandperspectiv", processPath: "", platformBinary: false, teamID: "3Z75QZGN66"))
    }

    @Test("a process path quiets that path only")
    func processPathQuietsPath() throws {
        let entry = try quietListEntryForMCPAdd(signature: nil, processPath: "/usr/local/bin/scanner", existingEntries: [])

        #expect(entry.matchCriteria == ProcessMatchCriteria(signingID: "", processPath: "/usr/local/bin/scanner", platformBinary: false, teamID: ""))
    }

    @Test("a request without a signature or a process path is refused")
    func missingTargetIsRefused() {
        #expect(throws: MCPToolFailure.quietEntryWithoutTarget) {
            try quietListEntryForMCPAdd(signature: nil, processPath: nil, existingEntries: [])
        }
    }

    @Test("a request with both a signature and a process path is refused")
    func bothTargetsAreRefused() {
        #expect(throws: MCPToolFailure.quietEntryWithBothTargets) {
            try quietListEntryForMCPAdd(
                signature: ProcessSignature(teamID: appleTeamID, signingID: indexerHostSigningID),
                processPath: "/usr/local/bin/scanner",
                existingEntries: []
            )
        }
    }

    @Test("a wildcard signature is refused", arguments: [
        ProcessSignature(teamID: appleTeamID, signingID: "*"),
        ProcessSignature(teamID: "*", signingID: "*"),
        ProcessSignature(teamID: "*", signingID: "com.example.app"),
    ])
    func wildcardSignatureIsRefused(signature: ProcessSignature) {
        #expect(throws: MCPToolFailure.wildcardQuietSignature(signature)) {
            try quietListEntryForMCPAdd(signature: signature, processPath: nil, existingEntries: [])
        }
    }

    @Test("a relative process path is refused")
    func relativeProcessPathIsRefused() {
        #expect(throws: MCPToolFailure.relativeQuietProcessPath("bin/scanner")) {
            try quietListEntryForMCPAdd(signature: nil, processPath: "bin/scanner", existingEntries: [])
        }
    }

    @Test("a process that an existing entry already quiets is refused")
    func duplicateIsRefused() {
        let baselineIndexerEntry = baselineQuietList[1]

        #expect(throws: MCPToolFailure.processAlreadyQuieted(baselineIndexerEntry)) {
            try quietListEntryForMCPAdd(
                signature: ProcessSignature(teamID: appleTeamID, signingID: baselineIndexerEntry.signingID),
                processPath: nil,
                existingEntries: baselineQuietList
            )
        }
    }

    @Test("add_quiet_entry arguments with a signature give a signature entry")
    func addArgumentsWithSignature() throws {
        let arguments = MCPArguments(["signature": .string("3Z75QZGN66:net.sourceforge.grandperspectiv")])

        let entry = try mcpQuietEntryToAdd(arguments, existingEntries: [])

        #expect(entry.matchCriteria == ProcessMatchCriteria(signingID: "net.sourceforge.grandperspectiv", processPath: "", platformBinary: false, teamID: "3Z75QZGN66"))
    }

    @Test("add_quiet_entry arguments with a process path give a path entry")
    func addArgumentsWithProcessPath() throws {
        let arguments = MCPArguments(["process_path": .string("/usr/local/bin/scanner")])

        let entry = try mcpQuietEntryToAdd(arguments, existingEntries: [])

        #expect(entry.matchCriteria == ProcessMatchCriteria(signingID: "", processPath: "/usr/local/bin/scanner", platformBinary: false, teamID: ""))
    }

    @Test("add_quiet_entry arguments with both targets are refused")
    func addArgumentsWithBothTargets() {
        let arguments = MCPArguments([
            "signature": .string("3Z75QZGN66:net.sourceforge.grandperspectiv"),
            "process_path": .string("/usr/local/bin/scanner"),
        ])

        #expect(throws: MCPToolFailure.quietEntryWithBothTargets) {
            try mcpQuietEntryToAdd(arguments, existingEntries: [])
        }
    }

    @Test("add_quiet_entry arguments with a malformed signature are refused")
    func addArgumentsWithMalformedSignature() {
        let arguments = MCPArguments(["signature": .string("net.sourceforge.grandperspectiv")])

        #expect(throws: MCPToolFailure.malformedSignature(.signature, entry: "net.sourceforge.grandperspectiv")) {
            try mcpQuietEntryToAdd(arguments, existingEntries: [])
        }
    }

    @Test("add_quiet_entry arguments with a process_path that is not a string are refused")
    func addArgumentsWithNonStringProcessPath() {
        let arguments = MCPArguments(["process_path": .int(1)])

        #expect(throws: MCPToolFailure.wrongParameterType(.processPath, expected: .string, received: "int")) {
            try mcpQuietEntryToAdd(arguments, existingEntries: [])
        }
    }

    // MARK: - remove_quiet_entry

    @Test("remove_quiet_entry finds the user entry by id")
    func removeFindsUserEntry() throws {
        let arguments = MCPArguments(["id": .string(userEntry.id.uuidString)])

        #expect(try mcpQuietEntryToRemove(arguments, userEntries: [userEntry]) == userEntry)
    }

    @Test("remove_quiet_entry refuses an id that is not a user entry")
    func removeRefusesBaselineEntry() {
        let baselineID = baselineQuietList[0].id
        let arguments = MCPArguments(["id": .string(baselineID.uuidString)])

        #expect(throws: MCPToolFailure.userQuietEntryNotFound(baselineID)) {
            try mcpQuietEntryToRemove(arguments, userEntries: [userEntry])
        }
    }

    @Test("remove_quiet_entry without an id is a missing parameter")
    func removeWithoutID() {
        #expect(throws: MCPToolFailure.missingParameter(.id)) {
            try mcpQuietEntryToRemove(MCPArguments([:]), userEntries: [userEntry])
        }
    }

    // MARK: - Failure text

    @Test("each quiet list refusal has its text")
    func refusalText() {
        let wildcard = ProcessSignature(teamID: appleTeamID, signingID: "*")
        let baselineIndexerEntry = baselineQuietList[1]

        #expect(MCPToolFailure.quietEntryWithoutTarget.message == "The entry was not saved. Pass signature or process_path.")
        #expect(MCPToolFailure.quietEntryWithBothTargets.message == "The entry was not saved. Pass signature or process_path, not both.")
        #expect(MCPToolFailure.wildcardQuietSignature(wildcard).message == "The entry was not saved. The signature \"apple:*\" contains a wildcard. List each process by team ID and signing ID.")
        #expect(MCPToolFailure.relativeQuietProcessPath("bin/scanner").message == "The entry was not saved. process_path \"bin/scanner\" is not an absolute path.")
        #expect(MCPToolFailure.processAlreadyQuieted(baselineIndexerEntry).message == "The entry was not saved. The quiet list entry D0000000-0000-0000-0000-000000000002 already quiets this process.")
        #expect(MCPToolFailure.userQuietEntryNotFound(userEntry.id).message == "No user quiet entry with id 75D944A4-AE96-4CDC-95B9-AB7E384585CD. Only user quiet entries can be changed through MCP.")
    }
}
