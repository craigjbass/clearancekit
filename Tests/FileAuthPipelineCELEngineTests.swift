//
//  FileAuthPipelineCELEngineTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

// MARK: - FileAuthPipelineCELEngineTests

@Suite("FileAuthPipeline CEL engine", .serialized)
struct FileAuthPipelineCELEngineTests {
    private static let responseTimeout: DispatchTimeInterval = .seconds(10)
    private static let processIdentity = ProcessIdentity(pid: 100, pidVersion: 1)
    private static let responsibleIdentity = ProcessIdentity(pid: 300, pidVersion: 4)
    private static let celOnlyPath = "/cel-only"
    private static let unprotectedPath = "/unprotected/file"
    private static let parentPath = "/usr/bin/parent"
    private static let readsResponsible = "responsible == null ? DENY : ALLOW"
    private static let readsResponsibleForNetworkingOnly = "process.signing_id in [\"com.apple.WebKit.Networking\"] ? (responsible == null ? DENY : ALLOW) : DENY"
    private static let readsAncestors = "process.ancestors.exists(ancestor, ancestor.path == \"/usr/bin/parent\") ? ALLOW : DENY"
    private static let networkingProcessPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
    private static let networkingSigningID = "com.apple.WebKit.Networking"

    // MARK: Fakes

    private final class FakeProcessTree: @unchecked Sendable, ProcessTreeProtocol {
        private let recordsByIdentity: [ProcessIdentity: ProcessRecord]
        private let ancestorsByIdentity: [ProcessIdentity: [AncestorInfo]]

        init(records: [ProcessRecord] = [], ancestors: [AncestorInfo] = []) {
            self.recordsByIdentity = Dictionary(uniqueKeysWithValues: records.map { ($0.identity, $0) })
            self.ancestorsByIdentity = [FileAuthPipelineCELEngineTests.processIdentity: ancestors]
        }

        func insert(_ record: ProcessRecord) {}
        func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {}
        func remove(identity: ProcessIdentity) {}
        func contains(identity: ProcessIdentity) -> Bool { ancestorsByIdentity[identity] != nil }
        func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] { ancestorsByIdentity[identity] ?? [] }
        func record(of identity: ProcessIdentity) -> ProcessRecord? { recordsByIdentity[identity] }
        func allRecords() -> [ProcessRecord] { [] }
    }

    private struct FakeFailingExpression: CELCompiledExpression {
        let resultType = CELType.decision

        func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError> {
            .failure(.evaluationFailed("fake failure"))
        }
    }

    private final class FakePolicySequence: @unchecked Sendable {
        private let remaining: OSAllocatedUnfairLock<[EnforcedPolicy]>
        private let last: EnforcedPolicy

        init(first: EnforcedPolicy, then last: EnforcedPolicy) {
            self.remaining = OSAllocatedUnfairLock(initialState: [first])
            self.last = last
        }

        func next() -> EnforcedPolicy {
            remaining.withLock { policies in
                guard !policies.isEmpty else { return last }
                return policies.removeFirst()
            }
        }
    }

    private struct PipelineOutcome {
        let allowed: Bool
        let cache: Bool
        let decision: PolicyDecision?
        let metrics: PipelineMetrics
    }

    private struct AuthorizationRequest {
        let sessions: [AuthorizationSessionRequirement]
        let subject: AuthorizationSubject
    }

    // MARK: Helpers

    private func definition(
        _ appliesPath: String = celOnlyPath,
        appliesCondition: String? = nil,
        evaluation: String
    ) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: appliesPath,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    private func celPolicy(faaRules: [FAARule] = [], managedCELRules: [CELRuleDefinition] = [], userCELRules: [CELRuleDefinition] = []) -> EnforcedPolicy {
        .cel(CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: managedCELRules,
            userRules: faaRules,
            userCELRules: userCELRules
        )))
    }

    private func event(
        path: String,
        operation: FileOperation = .open,
        accessKind: AccessKind = .write,
        processPath: String = "/usr/bin/test",
        teamID: String = "",
        signingID: String = "",
        responsibleIdentity: ProcessIdentity = processIdentity,
        respond: @escaping @Sendable (Bool, Bool) -> Void
    ) -> FileAuthEvent {
        FileAuthEvent(
            correlationID: UUID(),
            operation: operation,
            accessKind: accessKind,
            path: path,
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: Self.processIdentity,
            responsibleIdentity: responsibleIdentity,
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

    private func responsibleRecord() -> ProcessRecord {
        ProcessRecord(
            identity: Self.responsibleIdentity,
            parentIdentity: ProcessIdentity(pid: 1, pidVersion: 1),
            path: "/Applications/Example.app/Contents/MacOS/Example",
            teamID: "EXAMPLETEAM",
            signingID: "com.example.app",
            uid: 501,
            gid: 20
        )
    }

    private func makePipeline(
        processTree: FakeProcessTree,
        policyProvider: @escaping @Sendable () -> EnforcedPolicy,
        allowlist: [AllowlistEntry] = [],
        postRespond: @escaping @Sendable (FileAuthEvent, PolicyDecision, [AncestorInfo], UInt64) -> Void = { _, _, _, _ in },
        authorizationHandler: @escaping @Sendable (FileAuthEvent, [AuthorizationSessionRequirement], AuthorizationSubject) -> Void = { _, _, _ in Issue.record("unexpected authorization request") },
        eventBufferCapacity: Int = 1024,
        auditLogAllowDecisions: AuditLogAllowDecisions = .omitted,
        policyGeneration: PolicyGeneration = PolicyGeneration()
    ) -> FileAuthPipeline {
        FileAuthPipeline(
            processTree: processTree,
            policyProvider: policyProvider,
            allowlistProvider: { allowlist },
            ancestorAllowlistProvider: { [] },
            postRespond: postRespond,
            authorizationHandler: authorizationHandler,
            eventBufferCapacity: eventBufferCapacity,
            shadowEnabled: { false },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { auditLogAllowDecisions },
            policyGeneration: policyGeneration
        )
    }

    private func outcome(
        policyProvider: @escaping @Sendable () -> EnforcedPolicy,
        processTree: FakeProcessTree = FakeProcessTree(),
        allowlist: [AllowlistEntry] = [],
        auditLogAllowDecisions: AuditLogAllowDecisions = .omitted,
        policyGeneration: PolicyGeneration = PolicyGeneration(),
        event makeEvent: (@escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent
    ) -> PipelineOutcome? {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let response = OSAllocatedUnfairLock(initialState: (allowed: false, cache: false))
        let capturedDecision = OSAllocatedUnfairLock<PolicyDecision?>(initialState: nil)
        let pipeline = makePipeline(
            processTree: processTree,
            policyProvider: policyProvider,
            allowlist: allowlist,
            postRespond: { _, decision, _, _ in
                capturedDecision.withLock { $0 = decision }
                postRespondCalled.signal()
            },
            auditLogAllowDecisions: auditLogAllowDecisions,
            policyGeneration: policyGeneration
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(makeEvent { allowed, cache in
            response.withLock { $0 = (allowed, cache) }
            responded.signal()
        })
        guard responded.wait(timeout: .now() + Self.responseTimeout) == .success,
              postRespondCalled.wait(timeout: .now() + Self.responseTimeout) == .success else {
            Issue.record("the pipeline did not respond")
            return nil
        }
        let finalResponse = response.withLock { $0 }
        return PipelineOutcome(
            allowed: finalResponse.allowed,
            cache: finalResponse.cache,
            decision: capturedDecision.withLock { $0 },
            metrics: pipeline.metrics()
        )
    }

    private func outcome(
        policy: EnforcedPolicy,
        processTree: FakeProcessTree = FakeProcessTree(),
        allowlist: [AllowlistEntry] = [],
        auditLogAllowDecisions: AuditLogAllowDecisions = .omitted,
        event makeEvent: (@escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent
    ) -> PipelineOutcome? {
        outcome(policyProvider: { policy }, processTree: processTree, allowlist: allowlist, auditLogAllowDecisions: auditLogAllowDecisions, event: makeEvent)
    }

    private func authorizationRequest(policy: EnforcedPolicy, processTree: FakeProcessTree, responsibleIdentity: ProcessIdentity) -> AuthorizationRequest? {
        let handlerCalled = DispatchSemaphore(value: 0)
        let captured = OSAllocatedUnfairLock<AuthorizationRequest?>(initialState: nil)
        let pipeline = makePipeline(
            processTree: processTree,
            policyProvider: { policy },
            authorizationHandler: { _, sessions, subject in
                captured.withLock { $0 = AuthorizationRequest(sessions: sessions, subject: subject) }
                handlerCalled.signal()
            }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(event(path: "\(Self.celOnlyPath)/file", responsibleIdentity: responsibleIdentity) { _, _ in })
        guard handlerCalled.wait(timeout: .now() + Self.responseTimeout) == .success else {
            Issue.record("the pipeline did not call the authorization handler")
            return nil
        }
        return captured.withLock { $0 }
    }

    private func deniedRuleID(_ decision: PolicyDecision?) -> UUID? {
        guard case .denied(let ruleID, _, _, _, _) = decision else { return nil }
        return ruleID
    }

    private func isNoRuleApplies(_ decision: PolicyDecision?) -> Bool {
        guard case .noRuleApplies = decision else { return false }
        return true
    }

    // MARK: Decisions

    @Test("a CEL-only rule denies and the response is false")
    func celOnlyRuleDenies() {
        let celOnly = definition(evaluation: "DENY")

        let result = outcome(policy: celPolicy(userCELRules: [celOnly])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == false)
        #expect(deniedRuleID(result?.decision) == celOnly.id)
    }

    @Test("a stable CEL allow on an open is cached on the hot path")
    func stableCELAllowIsCachedOnHotPath() {
        let celOnly = definition(evaluation: "ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [celOnly])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.cache == true)
        #expect(result?.metrics.slowPathProcessedCount == 0)
        guard case .allowed(let ruleID, _, _, _, _) = result?.decision else {
            Issue.record("expected an allowed decision, got \(String(describing: result?.decision))")
            return
        }
        #expect(ruleID == celOnly.id)
    }

    @Test("REQUIRE_AUTHORIZATION on the process hands the process subject to the authorization handler")
    func processAuthorizationHandsProcessSubject() {
        let celOnly = definition(evaluation: "REQUIRE_AUTHORIZATION")

        let request = authorizationRequest(
            policy: celPolicy(userCELRules: [celOnly]),
            processTree: FakeProcessTree(),
            responsibleIdentity: Self.processIdentity
        )

        #expect(request?.sessions == [AuthorizationSessionRequirement(rulePrefix: Self.celOnlyPath, sessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration)])
        #expect(request?.subject.checkedProcess == .itself)
        #expect(request?.subject.processPath == "/usr/bin/test")
        #expect(request?.subject.processIdentity == Self.processIdentity)
    }

    @Test("REQUIRE_AUTHORIZATION on the responsible process hands the responsible subject to the authorization handler")
    func responsibleAuthorizationHandsResponsibleSubject() {
        let celOnly = definition(evaluation: "responsible == null ? DENY : REQUIRE_AUTHORIZATION")
        let record = responsibleRecord()

        let request = authorizationRequest(
            policy: celPolicy(userCELRules: [celOnly]),
            processTree: FakeProcessTree(records: [record]),
            responsibleIdentity: Self.responsibleIdentity
        )

        let responsibleFacts = ProcessFacts(processPath: record.path, teamID: record.teamID, signingID: record.signingID)
        #expect(request?.subject.checkedProcess == .responsible(responsibleFacts))
        #expect(request?.subject.processPath == record.path)
        #expect(request?.subject.processIdentity == Self.responsibleIdentity)
        #expect(request?.subject.sessionOwnerIdentity == Self.responsibleIdentity)
    }

    // ES caches the authorized flags of an open, and the allow is sent for
    // every flag, so the open is cached only when a write would also be
    // allowed. Here the applies condition is true for a write and the rule
    // denies, so the read allow is not cached.
    @Test("a false applies condition gives noRuleApplies and an allow that is not cached")
    func falseAppliesConditionGivesUncachedNoRuleApplies() {
        let writeOnly = definition(appliesCondition: "access == WRITE", evaluation: "DENY")

        let result = outcome(policy: celPolicy(userCELRules: [writeOnly])) {
            event(path: "\(Self.celOnlyPath)/file", accessKind: .read, respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
        #expect(isNoRuleApplies(result?.decision))
    }

    @Test("an evaluation error denies")
    func evaluationErrorDenies() throws {
        let compiled = try CELCompiler.compile("DENY", expecting: .decision).get()
        let failing = CELCompiledProgram(
            expression: FakeFailingExpression(),
            analysis: compiled.analysis,
            responsibleRead: compiled.responsibleRead,
            cost: compiled.cost,
            source: compiled.source,
            stringConstants: compiled.stringConstants
        )
        let ruleID = UUID()
        let rule = CELRule(
            id: ruleID,
            source: .user,
            title: "Failing rule",
            appliesPath: Self.celOnlyPath,
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: nil,
            evaluation: failing,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration
        )
        let deciding = CELDecidingPolicy(
            faaRules: [],
            policy: CELPolicy(rules: [rule]),
            compileFailures: [],
            responsibleRead: .never,
            mutePatterns: [Self.celOnlyPath]
        )

        let result = outcome(policy: .cel(deciding)) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == false)
        #expect(deniedRuleID(result?.decision) == ruleID)
    }

    @Test("a CEL rule that reads ancestors goes to the slow path")
    func ancestorReadingRuleGoesToSlowPath() {
        let gated = definition(evaluation: Self.readsAncestors)
        let processTree = FakeProcessTree(ancestors: [AncestorInfo(path: Self.parentPath, teamID: "", signingID: "")])

        let result = outcome(policy: celPolicy(userCELRules: [gated]), processTree: processTree) {
            event(path: "\(Self.celOnlyPath)/file", respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.metrics.slowQueueEnqueueCount == 1)
        #expect(result?.metrics.slowPathProcessedCount == 1)
    }

    @Test("the slow path decides with the policy captured at classification")
    func slowPathDecidesWithCapturedPolicy() {
        let gated = definition(evaluation: Self.readsAncestors)
        let sequence = FakePolicySequence(first: celPolicy(userCELRules: [gated]), then: celPolicy())

        let result = outcome(policyProvider: { sequence.next() }, processTree: FakeProcessTree()) {
            event(path: "\(Self.celOnlyPath)/file", respond: $0)
        }

        #expect(result?.allowed == false)
        #expect(deniedRuleID(result?.decision) == gated.id)
    }

    // MARK: Cache gate

    @Test("a stable CEL allow on an open is cached on the slow path")
    func stableCELAllowIsCachedOnSlowPath() {
        let untakenAncestorRead = definition(evaluation: "false ? (process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY) : ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [untakenAncestorRead])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.metrics.slowPathProcessedCount == 1)
        #expect(result?.cache == true)
    }

    @Test("a CEL allow whose write access denies is not cached")
    func celAllowWithWriteDenyIsNotCached() {
        let readOnly = definition(evaluation: "access == WRITE ? DENY : ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [readOnly])) {
            event(path: "\(Self.celOnlyPath)/file", accessKind: .read, respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
    }

    @Test("a CEL allow that reads responsible is not cached")
    func celAllowReadingResponsibleIsNotCached() {
        let readsResponsible = definition(evaluation: "responsible == null ? ALLOW : ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [readsResponsible])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
    }

    @Test("a CEL allow on a rename is not cached")
    func celAllowOnRenameIsNotCached() {
        let celOnly = definition(evaluation: "ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [celOnly])) {
            event(path: "\(Self.celOnlyPath)/file", operation: .rename, respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
    }

    @Test("the current engine never caches a rule allow")
    func currentEngineNeverCachesRuleAllow() {
        let rule = FAARule(protectedPathPrefix: Self.celOnlyPath, allowedProcessPaths: ["/usr/bin/test"])

        let result = outcome(policy: .currentEngine([rule])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
    }

    @Test("a CEL allow is not cached while allow decisions are logged")
    func celAllowIsNotCachedWhileAllowDecisionsAreLogged() {
        let celOnly = definition(evaluation: "ALLOW")
        let policy = celPolicy(userCELRules: [celOnly])

        let logged = outcome(policy: policy, auditLogAllowDecisions: .logged) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }
        let omitted = outcome(policy: policy, auditLogAllowDecisions: .omitted) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(logged?.allowed == true)
        #expect(logged?.cache == false)
        #expect(omitted?.cache == true)
    }

    @Test("a cached and an uncached CEL allow each add one to their counter")
    func cachedAndUncachedCELAllowsAreCounted() {
        let celOnly = definition(evaluation: "ALLOW")
        let policy = celPolicy(userCELRules: [celOnly])

        let cached = outcome(policy: policy) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }
        let uncached = outcome(policy: policy, auditLogAllowDecisions: .logged) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(cached?.metrics.ruleAllowsCached == 1)
        #expect(cached?.metrics.ruleAllowsUncached == 0)
        #expect(uncached?.metrics.ruleAllowsCached == 0)
        #expect(uncached?.metrics.ruleAllowsUncached == 1)
    }

    @Test("a rule allow that the policy generation downgrades counts as uncached")
    func downgradedRuleAllowCountsAsUncached() {
        let celOnly = definition(evaluation: "ALLOW")
        let policy = celPolicy(userCELRules: [celOnly])
        let policyGeneration = PolicyGeneration()

        let result = outcome(
            policyProvider: {
                policyGeneration.advance()
                return policy
            },
            policyGeneration: policyGeneration
        ) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.metrics.ruleAllowsCached == 0)
        #expect(result?.metrics.ruleAllowsUncached == 1)
    }

    @Test("a deny and a noRuleApplies allow do not count as rule allows")
    func deniesAndNoRuleAppliesAreNotCounted() {
        let denying = definition(evaluation: "DENY")

        let denied = outcome(policy: celPolicy(userCELRules: [denying])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }
        let unmatched = outcome(policy: celPolicy(userCELRules: [denying])) { event(path: "/elsewhere/file", respond: $0) }

        #expect(denied?.metrics.ruleAllowsCached == 0)
        #expect(denied?.metrics.ruleAllowsUncached == 0)
        #expect(unmatched?.metrics.ruleAllowsCached == 0)
        #expect(unmatched?.metrics.ruleAllowsUncached == 0)
    }

    @Test("a CEL allow on the slow path is counted")
    func slowPathCELAllowIsCounted() {
        let untakenAncestorRead = definition(evaluation: "false ? (process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY) : ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [untakenAncestorRead])) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.metrics.slowPathProcessedCount == 1)
        #expect(result?.metrics.ruleAllowsCached == 1)
    }

    @Test("a CEL allow decided before a policy change is not cached")
    func celAllowDecidedBeforePolicyChangeIsNotCached() {
        let celOnly = definition(evaluation: "ALLOW")
        let policy = celPolicy(userCELRules: [celOnly])
        let policyGeneration = PolicyGeneration()

        let result = outcome(
            policyProvider: {
                policyGeneration.advance()
                return policy
            },
            policyGeneration: policyGeneration
        ) { event(path: "\(Self.celOnlyPath)/file", respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
    }

    @Test("a stable CEL allow on a readdir is cached")
    func stableCELAllowOnReaddirIsCached() {
        let celOnly = definition(evaluation: "ALLOW")

        let result = outcome(policy: celPolicy(userCELRules: [celOnly])) {
            event(path: "\(Self.celOnlyPath)/directory", operation: .readdir, accessKind: .read, respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.cache == true)
    }

    @Test("a CEL allow is not cached after a cache clear failed")
    func celAllowIsNotCachedAfterFailedCacheClear() {
        let celOnly = definition(evaluation: "ALLOW")
        let policyGeneration = PolicyGeneration()
        policyGeneration.finishCacheClear(policyGeneration.beginCacheClear(), outcome: .failed)

        let result = outcome(policyProvider: { celPolicy(userCELRules: [celOnly]) }, policyGeneration: policyGeneration) {
            event(path: "\(Self.celOnlyPath)/file", respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
    }

    @Test("a noRuleApplies allow is not cached after a cache clear failed")
    func noRuleAppliesAllowIsNotCachedAfterFailedCacheClear() {
        let policyGeneration = PolicyGeneration()
        policyGeneration.finishCacheClear(policyGeneration.beginCacheClear(), outcome: .failed)

        let result = outcome(policyProvider: { celPolicy() }, policyGeneration: policyGeneration) {
            event(path: "/elsewhere/file", respond: $0)
        }

        #expect(isNoRuleApplies(result?.decision))
        #expect(result?.cache == false)
    }

    @Test("a CEL allow is cached again after a later cache clear succeeded")
    func celAllowIsCachedAfterLaterSuccessfulCacheClear() {
        let celOnly = definition(evaluation: "ALLOW")
        let policyGeneration = PolicyGeneration()
        policyGeneration.finishCacheClear(policyGeneration.beginCacheClear(), outcome: .failed)
        policyGeneration.finishCacheClear(policyGeneration.beginCacheClear(), outcome: .succeeded)

        let result = outcome(policyProvider: { celPolicy(userCELRules: [celOnly]) }, policyGeneration: policyGeneration) {
            event(path: "\(Self.celOnlyPath)/file", respond: $0)
        }

        #expect(result?.allowed == true)
        #expect(result?.cache == true)
    }

    @Test("a user CEL rule that reads responsible makes a noRuleApplies allow not cacheable")
    func responsibleReadingRuleMakesNoRuleAppliesUncacheable() {
        let readsResponsible = definition("/elsewhere", evaluation: Self.readsResponsible)

        let result = outcome(policy: celPolicy(userCELRules: [readsResponsible])) { event(path: Self.unprotectedPath, respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
        #expect(isNoRuleApplies(result?.decision))
    }

    @Test("an MDM or user CEL rule that reads responsible makes a globally allowed allow not cacheable",
          arguments: [CELRuleTier.mdm, .user])
    func responsibleReadingRuleMakesGlobalAllowUncacheable(tier: CELRuleTier) {
        let readsResponsible = definition(Self.celOnlyPath, evaluation: Self.readsResponsible)
        let policy = celPolicy(readsResponsibleRule: readsResponsible, tier: tier)
        let globallyAllowedTool = [AllowlistEntry(processPath: "/usr/bin/test")]

        let result = outcome(policy: policy, allowlist: globallyAllowedTool) { event(path: Self.celOnlyPath, respond: $0) }

        #expect(result?.allowed == true)
        #expect(result?.cache == false)
        #expect(isGloballyAllowed(result?.decision))
    }

    enum CELRuleTier {
        case mdm
        case user
    }

    private func celPolicy(readsResponsibleRule rule: CELRuleDefinition, tier: CELRuleTier) -> EnforcedPolicy {
        switch tier {
        case .mdm: return celPolicy(managedCELRules: [rule])
        case .user: return celPolicy(userCELRules: [rule])
        }
    }

    private func isGloballyAllowed(_ decision: PolicyDecision?) -> Bool {
        guard case .globallyAllowed = decision else { return false }
        return true
    }

    @Test("a CEL rule that reads responsible only for WebKit processes keeps other noRuleApplies allows cacheable")
    func guardedResponsibleReadKeepsOtherProcessesCacheable() {
        let guarded = definition("/elsewhere", evaluation: Self.readsResponsibleForNetworkingOnly)
        let ordinaryEvent = { (respond: @escaping @Sendable (Bool, Bool) -> Void) in
            event(path: Self.unprotectedPath, respond: respond)
        }
        let networkingEvent = { (respond: @escaping @Sendable (Bool, Bool) -> Void) in
            event(path: Self.unprotectedPath, accessKind: .read, processPath: Self.networkingProcessPath, teamID: appleTeamID, signingID: Self.networkingSigningID, respond: respond)
        }

        let ordinary = outcome(policy: celPolicy(userCELRules: [guarded]), event: ordinaryEvent)
        let networking = outcome(policy: celPolicy(userCELRules: [guarded]), event: networkingEvent)

        #expect(ordinary?.cache == true)
        #expect(networking?.cache == false)
    }

    @Test("a CEL rule that reads responsible at the top level makes a noRuleApplies allow of a WebKit process not cacheable")
    func topLevelResponsibleReadMakesEveryProcessUncacheable() {
        let readsResponsible = definition("/elsewhere", evaluation: Self.readsResponsible)

        let result = outcome(policy: celPolicy(userCELRules: [readsResponsible])) {
            event(path: Self.unprotectedPath, accessKind: .read, processPath: Self.networkingProcessPath, teamID: appleTeamID, signingID: Self.networkingSigningID, respond: $0)
        }

        #expect(result?.cache == false)
    }

    @Test("without a CEL rule that reads responsible, cacheability equals the current engine")
    func cacheabilityEqualsCurrentEngineWithoutResponsibleRead() {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let celOnly = definition(evaluation: "DENY")
        let ordinaryEvent = { (respond: @escaping @Sendable (Bool, Bool) -> Void) in
            event(path: Self.unprotectedPath, respond: respond)
        }
        let networkingEvent = { (respond: @escaping @Sendable (Bool, Bool) -> Void) in
            event(path: Self.unprotectedPath, accessKind: .read, processPath: Self.networkingProcessPath, teamID: appleTeamID, signingID: Self.networkingSigningID, respond: respond)
        }

        let celOrdinary = outcome(policy: celPolicy(faaRules: [rule], userCELRules: [celOnly]), event: ordinaryEvent)
        let currentOrdinary = outcome(policy: .currentEngine([rule]), event: ordinaryEvent)
        let celNetworking = outcome(policy: celPolicy(faaRules: [rule], userCELRules: [celOnly]), event: networkingEvent)
        let currentNetworking = outcome(policy: .currentEngine([rule]), event: networkingEvent)

        #expect(celOrdinary?.cache == true)
        #expect(currentOrdinary?.cache == true)
        #expect(celNetworking?.cache == false)
        #expect(currentNetworking?.cache == false)
    }

    // MARK: Dropped event

    @Test("a dropped event on a CEL-only path is denied with the CEL rule ID and path")
    func droppedEventOnCELOnlyPathIsDenied() {
        let celOnly = definition(evaluation: "ALLOW")
        let responded = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)
        let postedDecision = OSAllocatedUnfairLock<PolicyDecision?>(initialState: nil)
        let policy = celPolicy(userCELRules: [celOnly])
        let pipeline = makePipeline(
            processTree: FakeProcessTree(),
            policyProvider: { policy },
            postRespond: { _, decision, _, _ in postedDecision.withLock { $0 = decision } },
            eventBufferCapacity: 1
        )
        defer { pipeline.stop() }

        pipeline.submit(event(path: "/first") { _, _ in })
        pipeline.submit(event(path: "\(Self.celOnlyPath)/file") { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })
        #expect(responded.wait(timeout: .now() + Self.responseTimeout) == .success)

        #expect(allowedResult.withLock { $0 } == false)
        guard case .denied(let ruleID, let ruleName, let ruleSource, _, _) = postedDecision.withLock({ $0 }) else {
            Issue.record("expected a denied decision, got \(String(describing: postedDecision.withLock { $0 }))")
            return
        }
        #expect(ruleID == celOnly.id)
        #expect(ruleName == Self.celOnlyPath)
        #expect(ruleSource == .user)
    }
}

// Bundle protection turned off, so these tests cover the rule engines only.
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
