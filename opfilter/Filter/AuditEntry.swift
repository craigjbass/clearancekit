//
//  AuditEntry.swift
//  opfilter
//
//  The fields of one file-access audit log line.
//

import Foundation

struct AuditEntry: Equatable {
    let policyVersion: String
    let policyName: String
    let path: String
    let secondaryPath: String
    let accessType: String
    let decision: String
    let operationID: String
    let processID: pid_t
    let parentProcessID: pid_t
    let processName: String
    let processPath: String
    let userID: uid_t
    let userName: String
    let groupID: gid_t
    let groupName: String
    let teamID: String
    let signingID: String
    let ancestryTree: String
    let ancestrySignatures: String
    let ancestryUserNames: String
    let dwellNanoseconds: UInt64

    /// The line that the audit log writes when the sensitive fields are visible.
    /// It keeps the format of releases before the sensitive fields were redacted.
    var visibleLine: String {
        var fields = [
            "action=FILE_ACCESS",
            "policy_version=\(policyVersion)",
            "policy_name=\(policyName)",
            "path=\(path)",
        ]
        if !secondaryPath.isEmpty {
            fields.append("secondary_path=\(secondaryPath)")
        }
        fields.append(contentsOf: [
            "access_type=\(accessType)",
            "decision=\(decision)",
            "operation_id=\(operationID)",
            "pid=\(processID)",
            "ppid=\(parentProcessID)",
            "process=\(processName)",
            "processpath=\(processPath)",
            "uid=\(userID)",
            "user=\(userName)",
            "gid=\(groupID)",
            "group=\(groupName)",
            "team_id=\(teamID)",
            "codesigning_id=\(signingID)",
            "ancestry_tree=\(ancestryTree)",
            "dwell_ns=\(dwellNanoseconds)",
        ])
        return fields.joined(separator: "|")
    }
}
