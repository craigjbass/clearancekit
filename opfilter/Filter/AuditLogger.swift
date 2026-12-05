//
//  AuditLogger.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "faa")

// MARK: - AuditLogger

struct AuditLogger {
    private static let emptyAncestry = "()"

    private let accountNames: AccountNameResolver

    init(accountNames: AccountNameResolver) {
        self.accountNames = accountNames
    }

    func log(_ entry: AuditEntry, sensitiveFields: AuditLogSensitiveFields) {
        switch sensitiveFields {
        case .visible:
            logger.log("\(entry.visibleLine, privacy: .public)")
        case .redacted:
            logRedacted(entry)
        }
    }

    // The unified log sets the privacy of each interpolated value from a
    // constant, so the redacted line is one fixed format string. A hash mask
    // lets two redacted lines with the same path be joined, but anyone can
    // confirm a guessed path by hashing it.
    private func logRedacted(_ entry: AuditEntry) {
        logger.log("""
            action=FILE_ACCESS|policy_version=\(entry.policyVersion, privacy: .public)|\
            policy_name=\(entry.policyName, privacy: .private(mask: .hash))|\
            path=\(entry.path, privacy: .private(mask: .hash))|\
            secondary_path=\(entry.secondaryPath, privacy: .private(mask: .hash))|\
            access_type=\(entry.accessType, privacy: .public)|\
            decision=\(entry.decision, privacy: .public)|\
            operation_id=\(entry.operationID, privacy: .public)|\
            pid=\(entry.processID, privacy: .public)|\
            ppid=\(entry.parentProcessID, privacy: .public)|\
            process=\(entry.processName, privacy: .private(mask: .hash))|\
            processpath=\(entry.processPath, privacy: .private(mask: .hash))|\
            uid=\(entry.userID, privacy: .public)|\
            user=\(entry.userName, privacy: .private(mask: .hash))|\
            gid=\(entry.groupID, privacy: .public)|\
            group=\(entry.groupName, privacy: .private(mask: .hash))|\
            team_id=\(entry.teamID, privacy: .public)|\
            codesigning_id=\(entry.signingID, privacy: .public)|\
            ancestry_tree=\(entry.ancestrySignatures, privacy: .public)|\
            ancestry_users=\(entry.ancestryUserNames, privacy: .private(mask: .hash))|\
            dwell_ns=\(entry.dwellNanoseconds, privacy: .public)
            """)
    }

    func entry(_ decision: PolicyDecision, for fileEvent: FileAuthEvent, ancestors: [AncestorInfo], dwellNanoseconds: UInt64, operationID: UUID = UUID()) -> AuditEntry {
        AuditEntry(
            policyVersion: policyVersionString(for: decision),
            policyName: decision.policyName,
            path: fileEvent.path,
            secondaryPath: fileEvent.secondaryPath ?? "",
            accessType: fileEvent.operation.rawValue,
            decision: decision.isAllowed ? "ALLOW" : "DENIED",
            operationID: operationID.uuidString,
            processID: fileEvent.processID,
            parentProcessID: fileEvent.parentPID,
            processName: URL(fileURLWithPath: fileEvent.processPath).lastPathComponent,
            processPath: fileEvent.processPath,
            userID: fileEvent.uid,
            userName: accountNames.userName(fileEvent.uid),
            groupID: fileEvent.gid,
            groupName: accountNames.groupName(fileEvent.gid),
            teamID: resolveTeamID(teamID: fileEvent.teamID, signingID: fileEvent.signingID),
            signingID: resolveSigningID(teamID: fileEvent.teamID, signingID: fileEvent.signingID),
            ancestryTree: ancestryChain(ancestors.map { "user=\(accountNames.userName($0.uid)),\(signatureField(of: $0))" }),
            ancestrySignatures: ancestryChain(ancestors.map(signatureField(of:))),
            ancestryUserNames: ancestryChain(ancestors.map { accountNames.userName($0.uid) }),
            dwellNanoseconds: dwellNanoseconds
        )
    }

    private func policyVersionString(for decision: PolicyDecision) -> String {
        guard let source = decision.policySource else { return "" }
        switch source {
        case .builtin: return BuildInfo.gitHash
        case .user: return "user"
        case .mdm: return "mdm"
        }
    }

    private func signatureField(of ancestor: AncestorInfo) -> String {
        let team = resolveTeamID(teamID: ancestor.teamID, signingID: ancestor.signingID)
        let signing = resolveSigningID(teamID: ancestor.teamID, signingID: ancestor.signingID)
        return "signature=\(team):\(signing)"
    }

    private func ancestryChain(_ links: [String]) -> String {
        guard !links.isEmpty else { return Self.emptyAncestry }
        return links.map { "(\($0))" }.joined(separator: "->")
    }

    private func resolveTeamID(teamID: String, signingID: String) -> String {
        if teamID.isEmpty && signingID.isEmpty { return invalidSignature }
        return teamID
    }

    private func resolveSigningID(teamID: String, signingID: String) -> String {
        teamID.isEmpty && signingID.isEmpty ? invalidSignature : signingID
    }
}
