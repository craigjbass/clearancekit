//
//  FileAuthPipelineLazyLookupTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

// MARK: - FileAuthPipelineLazyLookupTests

@Suite("FileAuthPipeline lazy responsible and ancestry lookups", .serialized)
struct FileAuthPipelineLazyLookupTests {
    private static let responseTimeout: DispatchTimeInterval = .seconds(10)
    private static let processIdentity = ProcessIdentity(pid: 100, pidVersion: 1)
    private static let responsibleIdentity = ProcessIdentity(pid: 300, pidVersion: 4)
    private static let protectedPath = "/lazy-lookup"
    private static let parentPath = "/usr/bin/parent"
    private static let safariRuleID = UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000001")!
    private static let safariHistoryPath = "/Users/alice/Library/Safari/History.db"
    private static let safariPath = "/Applications/Safari.app/Contents/MacOS/Safari"
    private static let safariSigningID = "com.apple.Safari"
    private static let networkingPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
    private static let networkingSigningID = "com.apple.WebKit.Networking"

    // MARK: Fakes

    private struct LookupCounts: Equatable {
        var processAncestors = 0
        var responsibleRecords = 0
        var responsibleAncestors = 0
    }

    private final class FakeCountingProcessTree: Sendable, ProcessTreeProtocol {
        private let recordsByIdentity: [ProcessIdentity: ProcessRecord]
        private let ancestorsByIdentity: [ProcessIdentity: [AncestorInfo]]
        private let countStorage = OSAllocatedUnfairLock(initialState: LookupCounts())

        init(responsibleRecord: ProcessRecord?, processAncestors: [AncestorInfo] = []) {
            self.recordsByIdentity = responsibleRecord.map { [$0.identity: $0] } ?? [:]
            self.ancestorsByIdentity = [
                FileAuthPipelineLazyLookupTests.processIdentity: processAncestors,
                FileAuthPipelineLazyLookupTests.responsibleIdentity: [],
            ]
        }

        var counts: LookupCounts {
            countStorage.withLock { $0 }
        }

        func insert(_ record: ProcessRecord) {}
        func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {}
        func remove(identity: ProcessIdentity) {}
        func contains(identity: ProcessIdentity) -> Bool { identity == FileAuthPipelineLazyLookupTests.processIdentity }
        func allRecords() -> [ProcessRecord] { [] }

        func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] {
            countStorage.withLock { counts in
                switch identity {
                case FileAuthPipelineLazyLookupTests.processIdentity: counts.processAncestors += 1
                case FileAuthPipelineLazyLookupTests.responsibleIdentity: counts.responsibleAncestors += 1
                default: Issue.record("unexpected ancestors lookup for \(identity)")
                }
            }
            return ancestorsByIdentity[identity] ?? []
        }

        func record(of identity: ProcessIdentity) -> ProcessRecord? {
            countStorage.withLock { counts in
                guard identity == FileAuthPipelineLazyLookupTests.responsibleIdentity else {
                    Issue.record("unexpected record lookup for \(identity)")
                    return
                }
                counts.responsibleRecords += 1
            }
            return recordsByIdentity[identity]
        }
    }

    private struct PipelineOutcome {
        let decision: PolicyDecision?
        let counts: LookupCounts
        let metrics: PipelineMetrics
    }

    // MARK: Helpers

    private func definition(evaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: Self.protectedPath,
            appliesCondition: nil,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    private func policy(_ rules: [CELRuleDefinition]) -> EnforcedPolicy {
        EnforcedPolicy(CELDecidingPolicy(CELPolicySources(builtinRules: [], managedRules: [], userRules: rules)))
    }

    private func safariHistoryRule() throws -> CELRuleDefinition {
        let rules = builtInPresetCatalog.flatMap(\.rules)
        return try #require(rules.first { $0.id == Self.safariRuleID })
    }

    private func responsibleRecord(path: String, teamID: String, signingID: String) -> ProcessRecord {
        ProcessRecord(
            identity: Self.responsibleIdentity,
            parentIdentity: ProcessIdentity(pid: 1, pidVersion: 1),
            path: path,
            teamID: teamID,
            signingID: signingID,
            uid: 501,
            gid: 20
        )
    }

    private func safariRecord() -> ProcessRecord {
        responsibleRecord(path: Self.safariPath, teamID: appleTeamID, signingID: Self.safariSigningID)
    }

    private func strangerRecord() -> ProcessRecord {
        responsibleRecord(path: "/Applications/Stranger.app/Contents/MacOS/Stranger", teamID: "STRANGER01", signingID: "com.example.stranger")
    }

    private func event(
        path: String,
        processPath: String = "/usr/bin/test",
        teamID: String = "",
        signingID: String = "",
        respond: @escaping @Sendable (Bool, Bool) -> Void
    ) -> FileAuthEvent {
        FileAuthEvent(
            correlationID: UUID(),
            operation: .open,
            accessKind: .read,
            path: path,
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: Self.processIdentity,
            responsibleIdentity: Self.responsibleIdentity,
            processID: 100,
            parentPID: 1,
            parentPIDVersion: 0,
            processPath: processPath,
            teamID: teamID,
            signingID: signingID,
            uid: 501,
            gid: 20,
            ttyPath: nil,
            deadline: 0,
            respond: respond
        )
    }

    private func outcome(
        policy: EnforcedPolicy,
        processTree: FakeCountingProcessTree,
        ancestorAllowlist: [AncestorAllowlistEntry] = [],
        event makeEvent: (@escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent
    ) -> PipelineOutcome? {
        let postRespondCalled = DispatchSemaphore(value: 0)
        let capturedDecision = OSAllocatedUnfairLock<PolicyDecision?>(initialState: nil)
        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { policy },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { ancestorAllowlist },
            postRespond: { _, decision, _, _ in
                capturedDecision.withLock { $0 = decision }
                postRespondCalled.signal()
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(makeEvent { _, _ in })
        guard postRespondCalled.wait(timeout: .now() + Self.responseTimeout) == .success else {
            Issue.record("the pipeline did not respond")
            return nil
        }
        return PipelineOutcome(
            decision: capturedDecision.withLock { $0 },
            counts: processTree.counts,
            metrics: pipeline.metrics()
        )
    }

    private func allowedRuleID(_ decision: PolicyDecision?) -> UUID? {
        guard case .allowed(let ruleID, _, _, _, _) = decision else { return nil }
        return ruleID
    }

    // MARK: Slow path

    @Test("a slow-path rule that does not read responsible makes no responsible lookup")
    func slowPathRuleWithoutResponsibleReadMakesNoResponsibleLookup() {
        let readsAncestors = definition(evaluation: "process.ancestors.exists(ancestor, ancestor.path == \"/usr/bin/parent\") ? ALLOW : DENY")
        let processTree = FakeCountingProcessTree(
            responsibleRecord: strangerRecord(),
            processAncestors: [AncestorInfo(path: Self.parentPath, teamID: "", signingID: "")]
        )

        let result = outcome(policy: policy([readsAncestors]), processTree: processTree) {
            event(path: "\(Self.protectedPath)/file", respond: $0)
        }

        #expect(allowedRuleID(result?.decision) == readsAncestors.id)
        #expect(result?.metrics.slowPathProcessedCount == 1)
        #expect(result?.counts == LookupCounts(processAncestors: 2, responsibleRecords: 0, responsibleAncestors: 0))
    }

    // One lookup serves the ancestor allowlist and the rule. The event log
    // reads the process ancestors one more time after the decision.
    @Test("the ancestor allowlist and the rule evaluation share one process ancestry lookup")
    func ancestorAllowlistAndRuleShareOneAncestryLookup() {
        let readsAncestors = definition(evaluation: "process.ancestors.exists(ancestor, ancestor.path == \"/usr/bin/parent\") ? ALLOW : DENY")
        let processTree = FakeCountingProcessTree(
            responsibleRecord: strangerRecord(),
            processAncestors: [AncestorInfo(path: Self.parentPath, teamID: "", signingID: "")]
        )
        let unmatchedAncestor = AncestorAllowlistEntry(id: UUID(), signingID: "com.example.unmatched", processPath: "", platformBinary: false, teamID: "UNMATCHED1")

        let result = outcome(policy: policy([readsAncestors]), processTree: processTree, ancestorAllowlist: [unmatchedAncestor]) {
            event(path: "\(Self.protectedPath)/file", respond: $0)
        }

        #expect(allowedRuleID(result?.decision) == readsAncestors.id)
        #expect(result?.metrics.slowPathProcessedCount == 1)
        #expect(result?.counts == LookupCounts(processAncestors: 2, responsibleRecords: 0, responsibleAncestors: 0))
    }

    // The event log reads the process ancestors one time after the decision.
    @Test("a slow-path rule that does not read ancestors reads the process ancestors only for the event log")
    func slowPathRuleWithoutAncestorReadReadsAncestorsOnlyForEventLog() {
        let untakenAncestorRead = definition(evaluation: "false ? (process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY) : ALLOW")
        let processTree = FakeCountingProcessTree(responsibleRecord: strangerRecord())

        let result = outcome(policy: policy([untakenAncestorRead]), processTree: processTree) {
            event(path: "\(Self.protectedPath)/file", respond: $0)
        }

        #expect(allowedRuleID(result?.decision) == untakenAncestorRead.id)
        #expect(result?.metrics.slowPathProcessedCount == 1)
        #expect(result?.counts == LookupCounts(processAncestors: 1, responsibleRecords: 0, responsibleAncestors: 0))
    }

    @Test("a slow-path rule that reads responsible ancestors looks up the responsible record and its ancestors one time each")
    func slowPathResponsibleAncestorReadLooksUpOneTimeEach() {
        let readsResponsibleAncestors = definition(evaluation: "responsible == null ? DENY : (responsible.ancestors.exists(a, a.team_id == \"T\") ? DENY : ALLOW)")
        let processTree = FakeCountingProcessTree(responsibleRecord: strangerRecord())

        let result = outcome(policy: policy([readsResponsibleAncestors]), processTree: processTree) {
            event(path: "\(Self.protectedPath)/file", respond: $0)
        }

        #expect(allowedRuleID(result?.decision) == readsResponsibleAncestors.id)
        #expect(result?.metrics.slowPathProcessedCount == 1)
        #expect(result?.counts == LookupCounts(processAncestors: 1, responsibleRecords: 1, responsibleAncestors: 1))
    }

    // MARK: Safari rule on the hot path

    @Test("the Safari rule makes no responsible lookup for Safari itself")
    func safariRuleMakesNoResponsibleLookupForSafari() throws {
        let rule = try safariHistoryRule()
        let processTree = FakeCountingProcessTree(responsibleRecord: strangerRecord())

        let result = outcome(policy: policy([rule]), processTree: processTree) {
            event(path: Self.safariHistoryPath, processPath: Self.safariPath, teamID: appleTeamID, signingID: Self.safariSigningID, respond: $0)
        }

        guard case .allowed(let ruleID, _, _, _, let checkedProcess) = result?.decision else {
            Issue.record("expected an allowed decision, got \(String(describing: result?.decision))")
            return
        }
        #expect(ruleID == Self.safariRuleID)
        #expect(checkedProcess == .itself)
        #expect(result?.metrics.slowPathProcessedCount == 0)
        #expect(result?.counts.responsibleRecords == 0)
    }

    @Test("the Safari rule looks up the responsible record one time for a WebKit helper and allows Safari as responsible")
    func safariRuleLooksUpResponsibleOneTimeForWebKitHelper() throws {
        let rule = try safariHistoryRule()
        let processTree = FakeCountingProcessTree(responsibleRecord: safariRecord())

        let result = outcome(policy: policy([rule]), processTree: processTree) {
            event(path: Self.safariHistoryPath, processPath: Self.networkingPath, teamID: appleTeamID, signingID: Self.networkingSigningID, respond: $0)
        }

        guard case .allowed(let ruleID, _, _, _, let checkedProcess) = result?.decision else {
            Issue.record("expected an allowed decision, got \(String(describing: result?.decision))")
            return
        }
        #expect(ruleID == Self.safariRuleID)
        #expect(checkedProcess == .responsible(ProcessFacts(processPath: Self.safariPath, teamID: appleTeamID, signingID: Self.safariSigningID)))
        #expect(result?.counts == LookupCounts(processAncestors: 1, responsibleRecords: 1, responsibleAncestors: 0))
    }

    // GHSA-2v8w-v392-w5vx: a WebKit helper whose responsible process is not
    // in the process tree is denied.
    @Test("the Safari rule denies a WebKit helper whose responsible record lookup returns nil")
    func safariRuleDeniesWebKitHelperWithoutResponsibleRecord() throws {
        let rule = try safariHistoryRule()
        let processTree = FakeCountingProcessTree(responsibleRecord: nil)

        let result = outcome(policy: policy([rule]), processTree: processTree) {
            event(path: Self.safariHistoryPath, processPath: Self.networkingPath, teamID: appleTeamID, signingID: Self.networkingSigningID, respond: $0)
        }

        guard case .denied(let ruleID, _, _, _, let checkedProcess) = result?.decision else {
            Issue.record("expected a denied decision, got \(String(describing: result?.decision))")
            return
        }
        #expect(ruleID == Self.safariRuleID)
        #expect(checkedProcess == .unknownResponsible)
        #expect(result?.counts.responsibleRecords == 1)
    }
}

// Bundle protection turned off, so these tests cover the lookups of the rule engine only.
private func disabledBundleProtection() -> BundleProtectionEvaluator {
    BundleProtectionEvaluator(
        cache: BundleCodesignCache(
            currentTime: { Date(timeIntervalSince1970: 0) },
            executableEnumerator: { _ in
                Issue.record("bundle protection is off and reads no bundle")
                return []
            },
            signatureReader: { _ in nil }
        ),
        updaterSignaturesProvider: { [] },
        enabledProvider: { false }
    )
}
