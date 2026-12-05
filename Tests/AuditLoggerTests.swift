//
//  AuditLoggerTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("AuditLogger")
struct AuditLoggerTests {

    private let auditLogger = AuditLogger(accountNames: AccountNameResolver(
        userName: { uid in ["0": "root", "501": "alice"]["\(uid)"] ?? "\(uid)" },
        groupName: { gid in ["0": "wheel", "20": "staff"]["\(gid)"] ?? "\(gid)" }
    ))

    private func makeFileEvent(
        path: String = "/protected/file.txt",
        processPath: String = "/usr/bin/test",
        teamID: String = "TEAM1",
        signingID: String = "com.example.app",
        operation: FileOperation = .open,
        accessKind: AccessKind = .write,
        processID: pid_t = 100,
        parentPID: pid_t = 1,
        uid: uid_t = 0,
        gid: gid_t = 0
    ) -> FileAuthEvent {
        FileAuthEvent(
            correlationID: UUID(),
            operation: operation,
            accessKind: accessKind,
            path: path,
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: ProcessIdentity(pid: processID, pidVersion: 1),
            responsibleIdentity: ProcessIdentity(pid: processID, pidVersion: 1),
            processID: processID,
            parentPID: parentPID,
            parentPIDVersion: 0,
            processPath: processPath,
            teamID: teamID,
            signingID: signingID,
            uid: uid,
            gid: gid,
            ttyPath: nil,
            deadline: 0,
            respond: { _, _ in }
        )
    }

    @Test("an allowed decision gives the exact audit line")
    func allowedDecisionGivesExactLine() {
        let decision = PolicyDecision.allowed(
            ruleID: UUID(),
            ruleName: "allow-rule",
            ruleSource: .user,
            matchedCriterion: "",
            checkedProcess: .itself
        )
        let event = makeFileEvent(path: "/protected/file.txt", processPath: "/usr/bin/myapp", processID: 42, parentPID: 7)
        let operationID = UUID(uuidString: "12345678-1234-1234-1234-123456789ABC")!

        let entry = auditLogger.entry(decision, for: event, ancestors: [], dwellNanoseconds: 1500, operationID: operationID).visibleLine

        #expect(entry == "action=FILE_ACCESS|policy_version=user|policy_name=allow-rule|path=/protected/file.txt|access_type=open|decision=ALLOW|operation_id=12345678-1234-1234-1234-123456789ABC|pid=42|ppid=7|process=myapp|processpath=/usr/bin/myapp|uid=0|user=root|gid=0|group=wheel|team_id=TEAM1|codesigning_id=com.example.app|ancestry_tree=()|dwell_ns=1500")
    }

    @Test("a denied decision gives the exact audit line")
    func deniedDecisionGivesExactLine() {
        let decision = PolicyDecision.denied(
            ruleID: UUID(),
            ruleName: "deny-rule",
            ruleSource: .mdm,
            allowedCriteria: "",
            checkedProcess: .itself
        )
        let event = makeFileEvent(path: "/protected/secret.db", processPath: "/usr/bin/intruder", operation: .unlink, processID: 9, parentPID: 3)
        let ancestors = [AncestorInfo(path: "/bin/zsh", teamID: "ATEAM", signingID: "com.shell")]
        let operationID = UUID(uuidString: "ABCDEF01-2345-6789-ABCD-EF0123456789")!

        let entry = auditLogger.entry(decision, for: event, ancestors: ancestors, dwellNanoseconds: 0, operationID: operationID).visibleLine

        #expect(entry == "action=FILE_ACCESS|policy_version=mdm|policy_name=deny-rule|path=/protected/secret.db|access_type=unlink|decision=DENIED|operation_id=ABCDEF01-2345-6789-ABCD-EF0123456789|pid=9|ppid=3|process=intruder|processpath=/usr/bin/intruder|uid=0|user=root|gid=0|group=wheel|team_id=TEAM1|codesigning_id=com.example.app|ancestry_tree=(user=root,signature=ATEAM:com.shell)|dwell_ns=0")
    }

    @Test("entry starts with action=FILE_ACCESS")
    func entryStartsWithActionField() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.hasPrefix("action=FILE_ACCESS|"))
    }

    @Test("allowed decision produces ALLOW tag")
    func allowedDecisionProducesAllowTag() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|decision=ALLOW|"))
    }

    @Test("denied decision produces DENIED tag")
    func deniedDecisionProducesDeniedTag() {
        let decision = PolicyDecision.denied(
            ruleID: UUID(),
            ruleName: "test-rule",
            ruleSource: .user,
            allowedCriteria: "",
            checkedProcess: .itself
        )
        let entry = auditLogger.entry(decision, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|decision=DENIED|"))
    }

    @Test("entry includes path and process path fields")
    func entryIncludesPathFields() {
        let event = makeFileEvent(path: "/some/path/file.db", processPath: "/usr/bin/myapp")
        let entry = auditLogger.entry(.noRuleApplies, for: event, ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|path=/some/path/file.db|"))
        #expect(entry.contains("|processpath=/usr/bin/myapp|"))
        #expect(entry.contains("|process=myapp|"))
    }

    @Test("entry includes access_type from operation")
    func entryIncludesAccessType() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(operation: .open), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|access_type=open|"))
    }

    @Test("entry includes pid and ppid fields")
    func entryIncludesPidFields() {
        let event = makeFileEvent(processID: 42, parentPID: 7)
        let entry = auditLogger.entry(.noRuleApplies, for: event, ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|pid=42|"))
        #expect(entry.contains("|ppid=7|"))
    }

    @Test("entry includes dwell_ns field")
    func entryIncludesDwellNanoseconds() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 42000).visibleLine
        #expect(entry.contains("|dwell_ns=42000"))
    }

    @Test("entry includes operation_id as a valid UUID")
    func entryIncludesValidOperationID() {
        let fixedID = UUID(uuidString: "12345678-1234-1234-1234-123456789ABC")!
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0, operationID: fixedID).visibleLine
        #expect(entry.contains("|operation_id=12345678-1234-1234-1234-123456789ABC|"))
    }

    @Test("empty ancestors produce empty ancestry tree marker")
    func emptyAncestorsProduceEmptyTreeMarker() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|ancestry_tree=()|"))
    }

    @Test("multiple ancestors are formatted as a chain in input order")
    func multipleAncestorsFormattedAsChainInOrder() {
        let ancestors = [
            AncestorInfo(path: "/usr/bin/shell", teamID: "ATEAM", signingID: "com.shell"),
            AncestorInfo(path: "/usr/bin/parent", teamID: "BTEAM", signingID: "com.parent"),
        ]
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: ancestors, dwellNanoseconds: 0).visibleLine
        let firstRange = entry.range(of: "ATEAM:com.shell")
        let secondRange = entry.range(of: "BTEAM:com.parent")
        #expect(firstRange != nil)
        #expect(secondRange != nil)
        #expect(firstRange!.lowerBound < secondRange!.lowerBound)
        #expect(entry.contains(")->("))
    }

    @Test("builtin policy source produces git hash as policy version")
    func builtinPolicySourceProducesGitHash() {
        let decision = PolicyDecision.allowed(
            ruleID: UUID(),
            ruleName: "builtin-rule",
            ruleSource: .builtin,
            matchedCriterion: "process-path",
            checkedProcess: .itself
        )
        let entry = auditLogger.entry(decision, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|policy_version=\(BuildInfo.gitHash)|"))
    }

    @Test("user policy source produces 'user' as policy version")
    func userPolicySourceProducesUserVersion() {
        let decision = PolicyDecision.allowed(
            ruleID: UUID(),
            ruleName: "user-rule",
            ruleSource: .user,
            matchedCriterion: "process-path",
            checkedProcess: .itself
        )
        let entry = auditLogger.entry(decision, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|policy_version=user|"))
    }

    @Test("mdm policy source produces 'mdm' as policy version")
    func mdmPolicySourceProducesMdmVersion() {
        let decision = PolicyDecision.allowed(
            ruleID: UUID(),
            ruleName: "mdm-rule",
            ruleSource: .mdm,
            matchedCriterion: "process-path",
            checkedProcess: .itself
        )
        let entry = auditLogger.entry(decision, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|policy_version=mdm|"))
    }

    @Test("globally allowed decision produces empty policy version")
    func globallyAllowedProducesEmptyPolicyVersion() {
        let entry = auditLogger.entry(.globallyAllowed, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|policy_version=|"))
    }

    @Test("entry includes team and signing ID fields")
    func entryIncludesSignatureFields() {
        let event = makeFileEvent(teamID: "MYTEAM", signingID: "com.example.myapp")
        let entry = auditLogger.entry(.noRuleApplies, for: event, ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|team_id=MYTEAM|"))
        #expect(entry.contains("|codesigning_id=com.example.myapp|"))
    }

    @Test("invalid signature sentinel is used when both team and signing IDs are empty")
    func invalidSignatureSentinelWhenBothIDsEmpty() {
        let event = makeFileEvent(teamID: "", signingID: "")
        let entry = auditLogger.entry(.noRuleApplies, for: event, ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|team_id=\(invalidSignature)|"))
        #expect(entry.contains("|codesigning_id=\(invalidSignature)|"))
    }

    @Test("empty team ID is logged as-is when signing ID is set")
    func emptyTeamIDLoggedAsIs() {
        let event = makeFileEvent(teamID: "", signingID: "com.apple.example")
        let entry = auditLogger.entry(.noRuleApplies, for: event, ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|team_id=|"))
        #expect(entry.contains("|codesigning_id=com.apple.example|"))
    }

    @Test("entry includes policy_name field from decision")
    func entryIncludesPolicyName() {
        let decision = PolicyDecision.denied(
            ruleID: UUID(),
            ruleName: "my-policy-rule",
            ruleSource: .user,
            allowedCriteria: "",
            checkedProcess: .itself
        )
        let entry = auditLogger.entry(decision, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0).visibleLine
        #expect(entry.contains("|policy_name=my-policy-rule|"))
    }

    @Test("visible line with every field matches the format before redaction")
    func visibleLineMatchesPreviousFormat() {
        let event = makeFileEvent(path: "/Users/alice/secret.txt", processPath: "/usr/bin/cat", processID: 42, parentPID: 7, uid: 501, gid: 20)
        let ancestors = [AncestorInfo(path: "/bin/zsh", teamID: "", signingID: "com.apple.zsh", uid: 501)]
        let operationID = UUID(uuidString: "12345678-1234-1234-1234-123456789ABC")!

        let line = auditLogger.entry(.noRuleApplies, for: event, ancestors: ancestors, dwellNanoseconds: 9, operationID: operationID).visibleLine

        #expect(line == "action=FILE_ACCESS|policy_version=|policy_name=|path=/Users/alice/secret.txt|access_type=open|decision=ALLOW|operation_id=12345678-1234-1234-1234-123456789ABC|pid=42|ppid=7|process=cat|processpath=/usr/bin/cat|uid=501|user=alice|gid=20|group=staff|team_id=TEAM1|codesigning_id=com.example.app|ancestry_tree=(user=alice,signature=:com.apple.zsh)|dwell_ns=9")
    }

    @Test("redacted ancestry keeps the signatures and moves the user names to their own field")
    func redactedAncestrySplitsSignaturesFromUserNames() {
        let ancestors = [
            AncestorInfo(path: "/bin/zsh", teamID: "", signingID: "com.apple.zsh", uid: 501),
            AncestorInfo(path: "/sbin/launchd", teamID: "", signingID: "com.apple.xpc.launchd", uid: 0),
        ]

        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: ancestors, dwellNanoseconds: 0)

        #expect(entry.ancestrySignatures == "(signature=:com.apple.zsh)->(signature=:com.apple.xpc.launchd)")
        #expect(entry.ancestryUserNames == "(alice)->(root)")
    }

    @Test("redacted ancestry of no ancestors is the empty tree marker")
    func redactedAncestryOfNoAncestorsIsEmptyMarker() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0)

        #expect(entry.ancestrySignatures == "()")
        #expect(entry.ancestryUserNames == "()")
    }

    @Test("an event without a secondary path gives an empty secondary path field")
    func noSecondaryPathGivesEmptyField() {
        let entry = auditLogger.entry(.noRuleApplies, for: makeFileEvent(), ancestors: [], dwellNanoseconds: 0)

        #expect(entry.secondaryPath == "")
        #expect(!entry.visibleLine.contains("secondary_path="))
    }
}
