//
//  FileAuthPipelineTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

// MARK: - FakePipelineProcessTree

private final class FakePipelineProcessTree: @unchecked Sendable, ProcessTreeProtocol {
    var recordsByIdentity: [ProcessIdentity: ProcessRecord] = [:]
    var ancestorsByIdentity: [ProcessIdentity: [AncestorInfo]] = [:]

    func insert(_ record: ProcessRecord) {}
    func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {}
    func remove(identity: ProcessIdentity) {}

    func contains(identity: ProcessIdentity) -> Bool {
        ancestorsByIdentity[identity] != nil
    }

    func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] {
        ancestorsByIdentity[identity] ?? []
    }

    func record(of identity: ProcessIdentity) -> ProcessRecord? {
        recordsByIdentity[identity]
    }

    func allRecords() -> [ProcessRecord] { [] }
}

// MARK: - FakeShadowSink

private final class FakeShadowSink: @unchecked Sendable {
    private static let submissionTimeout: DispatchTimeInterval = .seconds(2)

    private let submissionsStorage = OSAllocatedUnfairLock(initialState: [CELShadowSubmission]())
    private let submitted = DispatchSemaphore(value: 0)

    var submit: @Sendable (CELShadowSubmission) -> Void {
        { [self] submission in
            submissionsStorage.withLock { $0.append(submission) }
            submitted.signal()
        }
    }

    var submissions: [CELShadowSubmission] {
        submissionsStorage.withLock { $0 }
    }

    func waitForSubmission() -> DispatchTimeoutResult {
        submitted.wait(timeout: .now() + Self.submissionTimeout)
    }
}

// MARK: - Helpers

private func identity(pid: pid_t = 100, version: UInt32 = 1) -> ProcessIdentity {
    ProcessIdentity(pid: pid, pidVersion: version)
}

private func fileAuthEvent(
    path: String,
    processPath: String = "/usr/bin/test",
    teamID: String = "",
    signingID: String = "",
    accessKind: AccessKind = .write,
    responsibleIdentity: ProcessIdentity = identity(),
    respond: @escaping @Sendable (Bool, Bool) -> Void
) -> FileAuthEvent {
    FileAuthEvent(
        correlationID: UUID(),
        operation: .open,
        accessKind: accessKind,
        path: path,
        secondaryPath: nil,
        movedEntryKind: .noDirectory,
        processIdentity: identity(),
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

private func directoryOperationEvent(
    operation: FileOperation,
    path: String,
    secondaryPath: String?,
    movedEntryKind: MovedEntryKind,
    accessKind: AccessKind = .write,
    processPath: String = "/tmp/poc",
    teamID: String = "",
    signingID: String = "",
    respond: @escaping @Sendable (Bool, Bool) -> Void
) -> FileAuthEvent {
    FileAuthEvent(
        correlationID: UUID(),
        operation: operation,
        accessKind: accessKind,
        path: path,
        secondaryPath: secondaryPath,
        movedEntryKind: movedEntryKind,
        processIdentity: identity(),
        responsibleIdentity: identity(),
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

enum AncestryOutcome: CaseIterable, Sendable {
    case matching
    case mismatching

    var ancestorPath: String {
        switch self {
        case .matching: return "/usr/bin/parent"
        case .mismatching: return "/usr/bin/stranger"
        }
    }

    var expectedAllowed: Bool {
        switch self {
        case .matching: return true
        case .mismatching: return false
        }
    }
}

// MARK: - FileAuthPipelineTests

@Suite("FileAuthPipeline", .serialized)
struct FileAuthPipelineTests {

    @Test("globally allowed event responds on hot path without entering slow queue")
    func globallyAllowedFastPath() {
        let processTree = FakePipelineProcessTree()
        let allowlist = [AllowlistEntry(processPath: "/usr/bin/test")]

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false
        var cacheResult = false

        let postRespondCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { allowlist },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/any/path") { allowed, cache in
            allowedResult = allowed
            cacheResult = cache
            responded.signal()
        }

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)
        #expect(cacheResult == true)

        let m = pipeline.metrics()
        #expect(m.eventBufferEnqueueCount == 1)
        #expect(m.hotPathProcessedCount == 1)
        #expect(m.hotPathRespondedCount == 1)
        #expect(m.slowQueueEnqueueCount == 0)
    }

    @Test("no-rule-applies event responds immediately on hot path")
    func noRuleAppliesFastPath() {
        let processTree = FakePipelineProcessTree()

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false

        let postRespondCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/unprotected/file") { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)

        let m = pipeline.metrics()
        #expect(m.hotPathRespondedCount == 1)
        #expect(m.slowQueueEnqueueCount == 0)
    }

    @Test("process-level-only event with empty ancestor allowlist responds on hot path")
    func processLevelOnlyFastPath() {
        let processTree = FakePipelineProcessTree()

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false

        let postRespondCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/usr/bin/test"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file") { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)

        let m = pipeline.metrics()
        #expect(m.hotPathRespondedCount == 1)
        #expect(m.slowQueueEnqueueCount == 0)
    }

    @Test("write-only rule on a read responds with cache=false (cache safety)")
    func writeOnlyRuleReadResponseDoesNotCache() {
        // A write-only rule covers /protected. A read of /protected/file
        // hits .processLevelOnly because the rule's path prefix matches —
        // the rule itself is then skipped by checkFAAPolicy because the
        // access is a read, but the responder must still use cache=false
        // so that a subsequent write to the same vnode by the same process
        // re-triggers the auth callback. Caching the read-allow would let
        // a later write bypass the rule entirely.
        let processTree = FakePipelineProcessTree()

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false
        var cacheResult = true  // start as true so a missing assignment fails the test

        let postRespondCalled = DispatchSemaphore(value: 0)

        let writeOnlyRule = FAARule(
            protectedPathPrefix: "/protected",
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.opendirectoryd")],
            enforceOnWriteOnly: true
        )

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([writeOnlyRule]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file", accessKind: .read) { allowed, cache in
            allowedResult = allowed
            cacheResult = cache
            responded.signal()
        }

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)
        #expect(cacheResult == false)
    }

    @Test("ancestry-required event enters slow queue and responds after evaluation")
    func ancestryRequiredSlowPath() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): [AncestorInfo(path: "/usr/bin/parent", teamID: "", signingID: "")]]

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false

        let postRespondCalled = DispatchSemaphore(value: 0)

        let rule = FAARule(
            protectedPathPrefix: "/protected",
            allowedAncestorProcessPaths: ["/usr/bin/parent"]
        )

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([rule]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file") { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)

        let m = pipeline.metrics()
        #expect(m.slowQueueEnqueueCount == 1)
        #expect(m.slowPathProcessedCount == 1)
    }

    @Test("full event buffer allows an event that no rule covers")
    func eventBufferFullDropsEvent() {
        let processTree = FakePipelineProcessTree()

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            eventBufferCapacity: 1,
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )

        let blockingEvent = fileAuthEvent(path: "/first") { _, _ in }
        _ = pipeline.submit(blockingEvent)

        let droppedEvent = fileAuthEvent(path: "/second") { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }
        pipeline.submit(droppedEvent)

        responded.wait()

        #expect(allowedResult == true)

        let m = pipeline.metrics()
        #expect(m.eventBufferDropCount == 1)
    }

    @Test("full slow queue drops event and responds allow")
    func slowQueueFullDropsEvent() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]

        let rule = FAARule(
            protectedPathPrefix: "/protected",
            allowedAncestorProcessPaths: ["/usr/bin/parent"]
        )

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([rule]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            slowQueueCapacity: 1,
            slowWorkerSemaphore: DispatchSemaphore(value: 0),
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let firstResponded = DispatchSemaphore(value: 0)
        let secondResponded = DispatchSemaphore(value: 0)

        let firstEvent = fileAuthEvent(path: "/protected/a") { _, _ in
            firstResponded.signal()
        }
        let secondEvent = fileAuthEvent(path: "/protected/b") { _, _ in
            secondResponded.signal()
        }

        pipeline.submit(firstEvent)

        Thread.sleep(forTimeInterval: 0.05)

        pipeline.submit(secondEvent)

        secondResponded.wait()

        let m = pipeline.metrics()
        #expect(m.slowQueueDropCount == 1)
    }

    @Test("full event buffer denies an event that a rule covers")
    func eventBufferFullDeniesProtectedPath() {
        let rule = FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])

        let (allowed, decision) = droppedEventOutcome(
            rules: [rule],
            droppedEvent: { fileAuthEvent(path: "/protected/secret", respond: $0) }
        )

        #expect(allowed == false)
        guard case .denied(let ruleID, _, _, _, _) = decision else {
            Issue.record("Expected .denied, got \(String(describing: decision))")
            return
        }
        #expect(ruleID == rule.id)
    }

    @Test("full event buffer allows a globally allowed process on a path that a rule covers")
    func eventBufferFullAllowsGloballyAllowedProcess() {
        let rule = FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])

        let (allowed, _) = droppedEventOutcome(
            rules: [rule],
            allowlist: [AllowlistEntry(processPath: "/usr/bin/test")],
            droppedEvent: { fileAuthEvent(path: "/protected/secret", respond: $0) }
        )

        #expect(allowed == true)
    }

    @Test("full event buffer denies a write into an app bundle")
    func eventBufferFullDeniesBundleWrite() {
        let (allowed, _) = droppedEventOutcome(
            rules: [],
            bundleProtectionEvaluator: makeBundleEvaluator(allowExternalUpdater: false),
            droppedEvent: { fileAuthEvent(path: "/Applications/Foo.app/Contents/MacOS/Foo", respond: $0) }
        )

        #expect(allowed == false)
    }

    @Test("full slow queue denies the dropped event")
    func slowQueueFullDeniesDroppedEvent() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let rule = FAARule(protectedPathPrefix: "/protected", allowedAncestorProcessPaths: ["/usr/bin/parent"])
        let secondResponded = DispatchSemaphore(value: 0)
        let secondAllowed = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([rule]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            slowQueueCapacity: 1,
            slowWorkerSemaphore: DispatchSemaphore(value: 0),
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(fileAuthEvent(path: "/protected/a") { _, _ in })
        Thread.sleep(forTimeInterval: 0.05)
        pipeline.submit(fileAuthEvent(path: "/protected/b") { allowed, _ in
            secondAllowed.withLock { $0 = allowed }
            secondResponded.signal()
        })
        secondResponded.wait()

        #expect(secondAllowed.withLock { $0 } == false)
    }

    private func droppedEventOutcome(
        rules: [FAARule],
        allowlist: [AllowlistEntry] = [],
        bundleProtectionEvaluator: BundleProtectionEvaluator = disabledBundleProtection(),
        droppedEvent: (@escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent
    ) -> (allowed: Bool, decision: PolicyDecision?) {
        let responded = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: false)
        let postedDecision = OSAllocatedUnfairLock<PolicyDecision?>(initialState: nil)
        let postRespondCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine(rules) },
            allowlistProvider: { allowlist },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, decision, _, _ in
                postedDecision.withLock { $0 = decision }
                postRespondCalled.signal()
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            eventBufferCapacity: 1,
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: bundleProtectionEvaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )

        pipeline.submit(fileAuthEvent(path: "/first") { _, _ in })
        pipeline.submit(droppedEvent { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })
        responded.wait()
        postRespondCalled.wait()

        return (allowedResult.withLock { $0 }, postedDecision.withLock { $0 })
    }

    @Test("an allow decided while the policy changes is not cached")
    func allowDecidedDuringPolicyChangeIsNotCached() {
        let policyGeneration = PolicyGeneration()
        let responded = DispatchSemaphore(value: 0)
        let cached = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: {
                policyGeneration.advance()
                return .currentEngine([])
            },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted },
            policyGeneration: policyGeneration
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(fileAuthEvent(path: "/unprotected/file") { _, cache in
            cached.withLock { $0 = cache }
            responded.signal()
        })
        responded.wait()

        #expect(cached.withLock { $0 } == false)
    }

    @Test("an allow decided with an unchanged policy is cached")
    func allowDecidedWithUnchangedPolicyIsCached() {
        let responded = DispatchSemaphore(value: 0)
        let cached = OSAllocatedUnfairLock(initialState: false)

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted },
            policyGeneration: PolicyGeneration()
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(fileAuthEvent(path: "/unprotected/file") { _, cache in
            cached.withLock { $0 = cache }
            responded.signal()
        })
        responded.wait()

        #expect(cached.withLock { $0 } == true)
    }

    @Test("metrics counters are accurate across multiple events")
    func metricsAccuracy() {
        let processTree = FakePipelineProcessTree()

        let allDone = DispatchSemaphore(value: 0)
        let count = OSAllocatedUnfairLock(initialState: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [AllowlistEntry(processPath: "/usr/bin/test")] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in
                let done = count.withLock { c -> Bool in
                    c += 1
                    return c >= 3
                }
                if done { allDone.signal() }
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        for _ in 0..<3 {
            let event = fileAuthEvent(path: "/any") { _, _ in }
            pipeline.submit(event)
        }

        allDone.wait()

        let m = pipeline.metrics()
        #expect(m.eventBufferEnqueueCount == 3)
        #expect(m.hotPathProcessedCount == 3)
        #expect(m.hotPathRespondedCount == 3)
        #expect(m.eventBufferDropCount == 0)
    }

    @Test("denies when secondary path is protected and process is not allowed")
    func secondaryPathDenied() {
        let processTree = FakePipelineProcessTree()

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false

        let postRespondCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = FileAuthEvent(
            correlationID: UUID(),
            operation: .rename,
            accessKind: .write,
            path: "/unprotected/source",
            secondaryPath: "/protected/dest",
            movedEntryKind: .noDirectory,
            processIdentity: identity(),
            responsibleIdentity: identity(),
            processID: 100,
            parentPID: 1,
            parentPIDVersion: 0,
            processPath: "/usr/bin/test",
            teamID: "",
            signingID: "",
            uid: 501,
            gid: 20,
            ttyPath: nil,
            deadline: 0,
            respond: { allowed, _ in
                allowedResult = allowed
                responded.signal()
            }
        )

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == false)
    }

    // MARK: - Bundle protection integration

    private func makeBundleEvaluator(allowExternalUpdater: Bool) -> BundleProtectionEvaluator {
        let cache = BundleCodesignCache(
            ttl: 60,
            currentTime: { Date(timeIntervalSince1970: 0) },
            executableEnumerator: { _ in ["/Applications/Foo.app/Contents/MacOS/Foo"] },
            signatureReader: { _ in "BUNDLE_TEAM" }
        )
        return BundleProtectionEvaluator(
            cache: cache,
            updaterSignaturesProvider: {
                allowExternalUpdater
                    ? [BundleUpdaterSignature(teamID: "UPDATER_TEAM", signingID: "com.updater.tool")]
                    : []
            }
        )
    }

    @Test("bundle write routes to slow path, evaluator allows external updater")
    func bundleWriteRoutesToSlowPath() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let evaluator = makeBundleEvaluator(allowExternalUpdater: true)

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false
        let postRespondCalled = DispatchSemaphore(value: 0)
        var postRespondDecision: PolicyDecision?

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, decision, _, _ in
                postRespondDecision = decision
                postRespondCalled.signal()
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(
            path: "/Applications/Foo.app/Contents/MacOS/Foo",
            teamID: "UPDATER_TEAM",
            signingID: "com.updater.tool",
            accessKind: .write
        ) { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }

        pipeline.submit(event)
        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)
        if case .allowed(_, _, _, let criterion, _) = postRespondDecision {
            #expect(criterion == "external updater")
        } else {
            Issue.record("Expected .allowed from evaluator, got \(String(describing: postRespondDecision))")
        }
    }

    @Test("bundle write with mismatching process identity: denied by evaluator")
    func bundleWriteDeniedByEvaluator() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let evaluator = makeBundleEvaluator(allowExternalUpdater: false)

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = true
        let postRespondCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(
            path: "/Applications/Foo.app/Contents/MacOS/Foo",
            teamID: "WRONG_TEAM",
            signingID: "com.wrong.process",
            accessKind: .write
        ) { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }

        pipeline.submit(event)
        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == false)
    }

    @Test("bundle read is NOT routed to the slow path")
    func bundleReadNotRouted() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]

        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        var postRespondDecision: PolicyDecision?

        let evaluator = makeBundleEvaluator(allowExternalUpdater: true)
        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, decision, _, _ in
                postRespondDecision = decision
                postRespondCalled.signal()
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(
            path: "/Applications/Foo.app/Contents/MacOS/Foo",
            accessKind: .read
        ) { _, _ in responded.signal() }

        pipeline.submit(event)
        responded.wait()
        postRespondCalled.wait()

        if case .noRuleApplies = postRespondDecision {
            // correct — read events fall through to normal policy
        } else {
            Issue.record("Expected .noRuleApplies for read, got \(String(describing: postRespondDecision))")
        }
    }

    private static let bundleScopePath = "/Applications/Example.app/Contents/Info.plist"

    private func bundleScopeReadOutcome(policy: EnforcedPolicy, allowlist: [AllowlistEntry] = []) -> PipelineOutcome {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        return runPipeline(
            processTree: processTree,
            policy: policy,
            allowlist: allowlist,
            bundleProtectionEvaluator: makeBundleEvaluator(allowExternalUpdater: false)
        ) { fileAuthEvent(path: Self.bundleScopePath, accessKind: .read, respond: $0) }
    }

    @Test("a read open inside a protected bundle that no rule covers is not cached")
    func uncoveredReadInsideBundleIsNotCached() {
        let outcome = bundleScopeReadOutcome(policy: .currentEngine([]))

        #expect(outcome.allowed == true)
        #expect(outcome.cache == false)
    }

    @Test("a globally allowed read open inside a protected bundle is not cached")
    func globallyAllowedReadInsideBundleIsNotCached() {
        let outcome = bundleScopeReadOutcome(policy: .currentEngine([]), allowlist: [AllowlistEntry(processPath: "/usr/bin/test")])

        #expect(outcome.allowed == true)
        #expect(outcome.cache == false)
        guard case .globallyAllowed = outcome.decision else {
            Issue.record("expected a globally allowed decision, got \(outcome.decision)")
            return
        }
    }

    @Test("a CEL allow inside a protected bundle is not cached")
    func celAllowInsideBundleIsNotCached() {
        let bundleRule = CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Applications/Example.app",
            appliesCondition: nil,
            evaluation: "ALLOW",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
        let policy = EnforcedPolicy.cel(CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [],
            userCELRules: [bundleRule]
        )))

        let outcome = bundleScopeReadOutcome(policy: policy)

        #expect(outcome.allowed == true)
        #expect(outcome.cache == false)
        guard case .allowed(let ruleID, _, _, _, _) = outcome.decision else {
            Issue.record("expected an allowed decision, got \(outcome.decision)")
            return
        }
        #expect(ruleID == bundleRule.id)
    }

    @Test("a slow-path write with an allowed bundle decision and a CEL allow is not cached")
    func slowPathBundleWriteWithCELAllowIsNotCached() {
        let bundleRule = CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Applications/Foo.app",
            appliesCondition: nil,
            evaluation: "ALLOW",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
        let policy = EnforcedPolicy.cel(CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [],
            userCELRules: [bundleRule]
        )))
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]

        let outcome = runPipeline(
            processTree: processTree,
            policy: policy,
            allowlist: [],
            bundleProtectionEvaluator: makeBundleEvaluator(allowExternalUpdater: true)
        ) {
            fileAuthEvent(
                path: "/Applications/Foo.app/Contents/MacOS/Foo",
                teamID: "UPDATER_TEAM",
                signingID: "com.updater.tool",
                accessKind: .write,
                respond: $0
            )
        }

        #expect(outcome.allowed == true)
        #expect(outcome.cache == false)
    }

    @Test("rename swap from inside an app bundle onto a protected directory is denied")
    func renameSwapFromBundleOntoProtectedDirectoryIsDenied() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let evaluator = makeBundleEvaluator(allowExternalUpdater: true)
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(
            operation: .rename,
            path: "/Applications/Foo.app/Contents/Resources/evildir",
            secondaryPath: "/Users/develop/goal",
            movedEntryKind: .directory,
            teamID: "UPDATER_TEAM",
            signingID: "com.updater.tool"
        ) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == false)
    }

    @Test("bundle denial wins over a rule that needs authorization")
    func bundleDenialWinsOverAuthorization() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let evaluator = makeBundleEvaluator(allowExternalUpdater: false)
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)
        let authorizationRequestCount = OSAllocatedUnfairLock(initialState: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", requiresAuthorization: true)]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in authorizationRequestCount.withLock { $0 += 1 } },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(
            operation: .rename,
            path: "/Applications/Foo.app/Contents/Resources/evildir",
            secondaryPath: "/Users/develop/goal",
            movedEntryKind: .directory,
            teamID: "WRONG_TEAM",
            signingID: "com.wrong.process"
        ) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == false)
        #expect(authorizationRequestCount.withLock { $0 } == 0)
    }

    @Test("copy out of an app bundle is not a bundle write", arguments: [FileOperation.clone, .copyfile])
    func copyOutOfBundleIsNotBundleWrite(operation: FileOperation) {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let evaluator = makeBundleEvaluator(allowExternalUpdater: false)
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: false)
        let postRespondDecision = OSAllocatedUnfairLock<PolicyDecision?>(initialState: nil)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, decision, _, _ in
                postRespondDecision.withLock { $0 = decision }
                postRespondCalled.signal()
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(
            operation: operation,
            path: "/Applications/Foo.app/Contents/Resources/Template/project.xcproj",
            secondaryPath: "/Users/develop/Untitled Project/project.xcproj",
            movedEntryKind: .noDirectory,
            teamID: "WRONG_TEAM",
            signingID: "com.wrong.process"
        ) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == true)
        guard case .noRuleApplies = postRespondDecision.withLock({ $0 }) else {
            Issue.record("Expected .noRuleApplies for a \(operation) out of a bundle, got \(String(describing: postRespondDecision.withLock { $0 }))")
            return
        }
    }

    @Test("copy into an app bundle by a process that does not sign the bundle is denied", arguments: [FileOperation.clone, .copyfile])
    func copyIntoBundleIsDenied(operation: FileOperation) {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let evaluator = makeBundleEvaluator(allowExternalUpdater: false)
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: evaluator,
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(
            operation: operation,
            path: "/private/tmp/payload",
            secondaryPath: "/Applications/Foo.app/Contents/MacOS/Foo",
            movedEntryKind: .noDirectory,
            teamID: "WRONG_TEAM",
            signingID: "com.wrong.process"
        ) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == false)
    }

    @Test("move or link into an app bundle by a process that does not sign the bundle is denied", arguments: [FileOperation.rename, .link])
    func moveOrLinkIntoBundleIsDenied(operation: FileOperation) {
        #expect(bundleOperationIsAllowed(
            operation: operation,
            path: "/private/tmp/payload",
            secondaryPath: "/Applications/Foo.app/Contents/MacOS/Foo"
        ) == false)
    }

    @Test("move or link out of an app bundle by a process that does not sign the bundle is denied", arguments: [FileOperation.rename, .link])
    func moveOrLinkOutOfBundleIsDenied(operation: FileOperation) {
        #expect(bundleOperationIsAllowed(
            operation: operation,
            path: "/Applications/Foo.app/Contents/MacOS/Foo",
            secondaryPath: "/private/tmp/payload"
        ) == false)
    }

    private func bundleOperationIsAllowed(operation: FileOperation, path: String, secondaryPath: String) -> Bool {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: makeBundleEvaluator(allowExternalUpdater: false),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(
            operation: operation,
            path: path,
            secondaryPath: secondaryPath,
            movedEntryKind: .noDirectory,
            teamID: "WRONG_TEAM",
            signingID: "com.wrong.process"
        ) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        return allowedResult.withLock { $0 }
    }

    @Test("directory operation on a parent of a protected path is denied", arguments: [FileOperation.rename, .clone, .copyfile])
    func directoryOperationOnParentIsDenied(operation: FileOperation) {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: operation, path: "/Users/develop/goal", secondaryPath: "/private/tmp/ck_clone_out", movedEntryKind: .directory) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == false)
    }

    @Test("directory rename on a parent of an ancestry-gated rule is decided on the slow path by ancestry", arguments: [AncestryOutcome.mismatching, .matching])
    func directoryRenameOnParentOfAncestryGatedRule(outcome: AncestryOutcome) {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): [AncestorInfo(path: outcome.ancestorPath, teamID: "", signingID: "")]]
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: false)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedAncestorProcessPaths: ["/usr/bin/parent"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .rename, path: "/Users/develop/goal", secondaryPath: "/private/tmp/out", movedEntryKind: .directory) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == outcome.expectedAllowed)
        #expect(pipeline.metrics().slowQueueEnqueueCount == 1)
    }

    @Test("open of a parent of a protected path is not covered by any rule")
    func openOfParentIsAllowedAndCacheable() {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let result = OSAllocatedUnfairLock(initialState: (allowed: false, cache: false))

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .open, path: "/Users/develop/goal", secondaryPath: nil, movedEntryKind: .noDirectory) { allowed, cache in
            result.withLock { $0 = (allowed, cache) }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(result.withLock { $0.allowed } == true)
        #expect(result.withLock { $0.cache } == true)
    }

    @Test("rename of a regular file that has the path of a parent is not covered by any rule")
    func renameOfRegularFileWithParentPathIsNotCovered() {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: false)
        var postRespondDecision: PolicyDecision?

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, decision, _, _ in
                postRespondDecision = decision
                postRespondCalled.signal()
            },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .rename, path: "/Users/develop/goal", secondaryPath: "/Users/develop/goal2", movedEntryKind: .noDirectory) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == true)
        guard case .noRuleApplies = postRespondDecision else {
            Issue.record("Expected .noRuleApplies, got \(String(describing: postRespondDecision))")
            return
        }
    }

    @Test("regular file swapped onto a protected directory is denied")
    func regularFileSwappedOntoProtectedDirectoryIsDenied() {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: true)

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .rename, path: "/Users/develop/planted-file", secondaryPath: "/Users/develop/goal", movedEntryKind: .directory) { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == false)
    }

    @Test("allow for a directory move that no rule covers is not cached")
    func uncoveredDirectoryMoveIsNotCached() {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let result = OSAllocatedUnfairLock(initialState: (allowed: false, cache: true))

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .rename, path: "/Users/develop/other", secondaryPath: "/Users/develop/other2", movedEntryKind: .directory) { allowed, cache in
            result.withLock { $0 = (allowed, cache) }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(result.withLock { $0.allowed } == true)
        #expect(result.withLock { $0.cache } == false)
    }

    @Test("allow for a globally allowed directory move is not cached")
    func globallyAllowedDirectoryMoveIsNotCached() {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let result = OSAllocatedUnfairLock(initialState: (allowed: false, cache: true))

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [AllowlistEntry(processPath: "/tmp/poc")] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .rename, path: "/Users/develop/goal", secondaryPath: "/private/tmp/out", movedEntryKind: .directory) { allowed, cache in
            result.withLock { $0 = (allowed, cache) }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(result.withLock { $0.allowed } == true)
        #expect(result.withLock { $0.cache } == false)
    }

    @Test("allow for a regular file move that no rule covers is not cached (ES does not cache rename)")
    func uncoveredRegularFileMoveIsNotCached() {
        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let result = OSAllocatedUnfairLock(initialState: (allowed: false, cache: false))

        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedProcessPaths: ["/allowed"])]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryOperationEvent(operation: .rename, path: "/Users/develop/other.txt", secondaryPath: "/Users/develop/other2.txt", movedEntryKind: .noDirectory) { allowed, cache in
            result.withLock { $0 = (allowed, cache) }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(result.withLock { $0.allowed } == true)
        #expect(result.withLock { $0.cache } == false)
    }

    // MARK: - CEL shadow submission

    private func shadowPipeline(
        processTree: FakePipelineProcessTree = FakePipelineProcessTree(),
        rules: [FAARule],
        allowlist: [AllowlistEntry] = [],
        ancestorAllowlist: [AncestorAllowlistEntry] = [],
        shadowEnabled: @escaping @Sendable () -> Bool = { true },
        sink: FakeShadowSink,
        postRespond: @escaping @Sendable (FileAuthEvent, PolicyDecision, [AncestorInfo], UInt64) -> Void = { _, _, _, _ in },
        authorizationHandler: @escaping @Sendable (FileAuthEvent, [AuthorizationSessionRequirement], AuthorizationSubject) -> Void = { _, _, _ in Issue.record("unexpected authorization request") },
        eventBufferCapacity: Int = 1024
    ) -> FileAuthPipeline {
        FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine(rules) },
            allowlistProvider: { allowlist },
            ancestorAllowlistProvider: { ancestorAllowlist },
            postRespond: postRespond,
            authorizationHandler: authorizationHandler,
            eventBufferCapacity: eventBufferCapacity,
            shadowEnabled: shadowEnabled,
            shadowSubmit: sink.submit,
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
    }

    @Test("a hot-path rule event submits to shadow after respond")
    func hotPathRuleEventSubmitsToShadowAfterRespond() {
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/usr/bin/test"])]
        let sink = FakeShadowSink()
        let respondedBeforeSubmission = OSAllocatedUnfairLock(initialState: false)
        let pipeline = shadowPipeline(rules: rules, sink: sink)
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file") { _, _ in
            respondedBeforeSubmission.withLock { $0 = sink.submissions.isEmpty }
        }
        pipeline.submit(event)

        #expect(sink.waitForSubmission() == .success)
        #expect(respondedBeforeSubmission.withLock { $0 } == true)
        #expect(sink.submissions.map(\.event.correlationID) == [event.correlationID])
        #expect(sink.submissions.map(\.policy.rules) == [rules])
    }

    @Test("a slow-path rule event submits to shadow after respond")
    func slowPathRuleEventSubmitsToShadowAfterRespond() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): [AncestorInfo(path: "/usr/bin/parent", teamID: "", signingID: "")]]
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedAncestorProcessPaths: ["/usr/bin/parent"])]
        let sink = FakeShadowSink()
        let respondedBeforeSubmission = OSAllocatedUnfairLock(initialState: false)
        let pipeline = shadowPipeline(processTree: processTree, rules: rules, sink: sink)
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file") { _, _ in
            respondedBeforeSubmission.withLock { $0 = sink.submissions.isEmpty }
        }
        pipeline.submit(event)

        #expect(sink.waitForSubmission() == .success)
        #expect(respondedBeforeSubmission.withLock { $0 } == true)
        #expect(sink.submissions.map(\.event.correlationID) == [event.correlationID])
        #expect(sink.submissions.map(\.policy.rules) == [rules])
        #expect(pipeline.metrics().slowPathProcessedCount == 1)
    }

    @Test("a requiresAuthorization event submits to shadow")
    func requiresAuthorizationEventSubmitsToShadow() {
        let rules = [FAARule(protectedPathPrefix: "/protected", requiresAuthorization: true)]
        let sink = FakeShadowSink()
        let handedToAuthorizationBeforeSubmission = OSAllocatedUnfairLock(initialState: false)
        let pipeline = shadowPipeline(rules: rules, sink: sink, authorizationHandler: { _, _, _ in
            handedToAuthorizationBeforeSubmission.withLock { $0 = sink.submissions.isEmpty }
        })
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file", teamID: "ABCDE12345", signingID: "com.example.app") { _, _ in
            Issue.record("the pipeline responded instead of asking for authorization")
        }
        pipeline.submit(event)

        #expect(sink.waitForSubmission() == .success)
        #expect(handedToAuthorizationBeforeSubmission.withLock { $0 } == true)
        #expect(sink.submissions.map(\.event.correlationID) == [event.correlationID])
        #expect(sink.submissions.map(\.policy.rules) == [rules])
    }

    @Test("a noRuleApplies event does not submit")
    func noRuleAppliesEventDoesNotSubmit() {
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/usr/bin/test"])]
        let sink = FakeShadowSink()
        let pipeline = shadowPipeline(rules: rules, sink: sink)
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(fileAuthEvent(path: "/unprotected/file") { _, _ in })
        let ruleEvent = fileAuthEvent(path: "/protected/file") { _, _ in }
        pipeline.submit(ruleEvent)

        #expect(sink.waitForSubmission() == .success)
        #expect(sink.submissions.map(\.event.correlationID) == [ruleEvent.correlationID])
    }

    @Test("a dropped event does not submit")
    func droppedEventDoesNotSubmit() {
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/usr/bin/test"])]
        let sink = FakeShadowSink()
        let pipeline = shadowPipeline(rules: rules, sink: sink, eventBufferCapacity: 1)

        let queuedEvent = fileAuthEvent(path: "/protected/first") { _, _ in }
        pipeline.submit(queuedEvent)
        pipeline.submit(fileAuthEvent(path: "/protected/second") { _, _ in })
        pipeline.start()
        defer { pipeline.stop() }

        #expect(sink.waitForSubmission() == .success)
        #expect(sink.submissions.map(\.event.correlationID) == [queuedEvent.correlationID])
        #expect(pipeline.metrics().eventBufferDropCount == 1)
    }

    @Test("a globally allowed event whose path matches a rule submits")
    func globallyAllowedRuleEventSubmits() {
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])]
        let sink = FakeShadowSink()
        let pipeline = shadowPipeline(rules: rules, allowlist: [AllowlistEntry(processPath: "/usr/bin/test")], sink: sink)
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file") { _, _ in }
        pipeline.submit(event)

        #expect(sink.waitForSubmission() == .success)
        #expect(sink.submissions.map(\.event.correlationID) == [event.correlationID])
        #expect(sink.submissions.map(\.policy.rules) == [rules])
    }

    @Test("a globally allowed event whose path matches no rule submits without a path classification")
    func globallyAllowedNoRuleEventSubmits() {
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])]
        let sink = FakeShadowSink()
        let pipeline = shadowPipeline(rules: rules, allowlist: [AllowlistEntry(processPath: "/usr/bin/test")], sink: sink)
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/unprotected/file") { _, _ in }
        pipeline.submit(event)

        #expect(sink.waitForSubmission() == .success)
        #expect(sink.submissions.map(\.event.correlationID) == [event.correlationID])
    }

    private let stopLoopsReturnTimeoutSeconds = 5

    @Test("after stop, the loops return and a submitted event is not processed")
    func stopReturnsLoopsAndLeavesSubmittedEventUnprocessed() {
        let hotPathQueue = DispatchQueue(label: "test.pipeline.hot")
        let slowDispatchQueue = DispatchQueue(label: "test.pipeline.slow-dispatch")
        let responded = OSAllocatedUnfairLock(initialState: false)
        let pipeline = FileAuthPipeline(
            processTree: FakePipelineProcessTree(),
            policyProvider: { .currentEngine([]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            hotPathQueue: hotPathQueue,
            slowDispatchQueue: slowDispatchQueue,
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        pipeline.stop()

        let loopsReturned = DispatchGroup()
        loopsReturned.enter()
        hotPathQueue.async { loopsReturned.leave() }
        loopsReturned.enter()
        slowDispatchQueue.async { loopsReturned.leave() }
        guard loopsReturned.wait(timeout: .now() + .seconds(stopLoopsReturnTimeoutSeconds)) == .success else {
            Issue.record("the pipeline loops did not return after stop")
            return
        }

        pipeline.submit(fileAuthEvent(path: "/file") { _, _ in responded.withLock { $0 = true } })
        hotPathQueue.sync {}

        #expect(responded.withLock { $0 } == false)
        #expect(pipeline.metrics().hotPathProcessedCount == 0)
    }

    @Test("a slow-path requiresAuthorization event submits to shadow")
    func slowPathRequiresAuthorizationEventSubmitsToShadow() {
        let rules = [FAARule(protectedPathPrefix: "/protected", requiresAuthorization: true)]
        let sink = FakeShadowSink()
        let handedToAuthorizationBeforeSubmission = OSAllocatedUnfairLock(initialState: false)
        let pipeline = shadowPipeline(
            rules: rules,
            ancestorAllowlist: [AncestorAllowlistEntry(processPath: "/usr/bin/unrelated")],
            sink: sink,
            authorizationHandler: { _, _, _ in
                handedToAuthorizationBeforeSubmission.withLock { $0 = sink.submissions.isEmpty }
            }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = fileAuthEvent(path: "/protected/file", teamID: "ABCDE12345", signingID: "com.example.app") { _, _ in
            Issue.record("the pipeline responded instead of asking for authorization")
        }
        pipeline.submit(event)

        #expect(sink.waitForSubmission() == .success)
        #expect(handedToAuthorizationBeforeSubmission.withLock { $0 } == true)
        #expect(sink.submissions.map(\.event.correlationID) == [event.correlationID])
        #expect(sink.submissions.map(\.policy.rules) == [rules])
        #expect(pipeline.metrics().slowPathProcessedCount == 1)
    }

    @Test("with the shadow flag off, a globally allowed rule event does not submit")
    func shadowFlagOffGloballyAllowedRuleEventDoesNotSubmit() {
        let rules = [FAARule(protectedPathPrefix: "/protected", allowedProcessPaths: ["/allowed"])]
        let sink = FakeShadowSink()
        let postRespondCalled = DispatchSemaphore(value: 0)
        let pipeline = shadowPipeline(
            rules: rules,
            allowlist: [AllowlistEntry(processPath: "/usr/bin/test")],
            shadowEnabled: { false },
            sink: sink,
            postRespond: { _, _, _, _ in postRespondCalled.signal() }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(fileAuthEvent(path: "/protected/file") { _, _ in })
        #expect(postRespondCalled.wait(timeout: .now() + .seconds(2)) == .success)
        pipeline.submit(fileAuthEvent(path: "/protected/other") { _, _ in })
        #expect(postRespondCalled.wait(timeout: .now() + .seconds(2)) == .success)

        #expect(sink.submissions.isEmpty)
    }

    @Test("with the shadow flag off, hot-path and slow-path rule events do not submit")
    func shadowFlagOffRuleEventsDoNotSubmit() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): [AncestorInfo(path: "/usr/bin/parent", teamID: "", signingID: "")]]
        let rules = [
            FAARule(protectedPathPrefix: "/hot", allowedProcessPaths: ["/usr/bin/test"]),
            FAARule(protectedPathPrefix: "/slow", allowedAncestorProcessPaths: ["/usr/bin/parent"]),
        ]
        let sink = FakeShadowSink()
        let postRespondCalled = DispatchSemaphore(value: 0)
        let pipeline = shadowPipeline(
            processTree: processTree,
            rules: rules,
            shadowEnabled: { false },
            sink: sink,
            postRespond: { _, _, _, _ in postRespondCalled.signal() }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(fileAuthEvent(path: "/hot/file") { _, _ in })
        #expect(postRespondCalled.wait(timeout: .now() + .seconds(2)) == .success)
        pipeline.submit(fileAuthEvent(path: "/slow/file") { _, _ in })
        #expect(postRespondCalled.wait(timeout: .now() + .seconds(2)) == .success)

        #expect(sink.waitForSubmission() == .timedOut)
        #expect(sink.submissions.isEmpty)
    }
}

// MARK: - Responsible process

private let networkingProcessPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
private let networkingSigningID = "com.apple.WebKit.Networking"
private let webKitResponsibleIdentity = ProcessIdentity(pid: 300, pidVersion: 4)

private func responsibleRecord(signingID: String, teamID: String, identity: ProcessIdentity = webKitResponsibleIdentity) -> ProcessRecord {
    ProcessRecord(
        identity: identity,
        parentIdentity: ProcessIdentity(pid: 1, pidVersion: 1),
        path: "/Applications/Example.app/Contents/MacOS/Example",
        teamID: teamID,
        signingID: signingID,
        uid: 501,
        gid: 20
    )
}

private func safariOnlyRule() -> FAARule {
    FAARule(
        protectedPathPrefix: "/protected",
        allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.Safari")]
    )
}

private struct PipelineOutcome {
    let allowed: Bool
    let cache: Bool
    let decision: PolicyDecision
}

private func runPipeline(
    processTree: FakePipelineProcessTree,
    rules: [FAARule],
    allowlist: [AllowlistEntry] = [],
    event makeEvent: (@escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent
) -> PipelineOutcome {
    runPipeline(
        processTree: processTree,
        policy: .currentEngine(rules),
        allowlist: allowlist,
        bundleProtectionEvaluator: disabledBundleProtection(),
        event: makeEvent
    )
}

private func runPipeline(
    processTree: FakePipelineProcessTree,
    policy: EnforcedPolicy,
    allowlist: [AllowlistEntry],
    bundleProtectionEvaluator: BundleProtectionEvaluator,
    event makeEvent: (@escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent
) -> PipelineOutcome {
    let responded = DispatchSemaphore(value: 0)
    let postRespondCalled = DispatchSemaphore(value: 0)
    let response = OSAllocatedUnfairLock(initialState: (allowed: false, cache: false))
    let capturedDecision = OSAllocatedUnfairLock<PolicyDecision?>(initialState: nil)

    let pipeline = FileAuthPipeline(
        processTree: processTree,
        policyProvider: { policy },
        allowlistProvider: { allowlist },
        ancestorAllowlistProvider: { [] },
        postRespond: { _, decision, _, _ in
            capturedDecision.withLock { $0 = decision }
            postRespondCalled.signal()
        },
        authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
        shadowEnabled: { true },
        shadowSubmit: { _ in },
        bundleProtectionEvaluator: bundleProtectionEvaluator,
        auditLogAllowDecisionsProvider: { .omitted }
    )
    pipeline.start()
    defer { pipeline.stop() }

    pipeline.submit(makeEvent { allowed, cache in
        response.withLock { $0 = (allowed, cache) }
        responded.signal()
    })

    responded.wait()
    postRespondCalled.wait()

    let finalResponse = response.withLock { $0 }
    guard let decision = capturedDecision.withLock({ $0 }) else {
        preconditionFailure("postRespond ran without a decision")
    }
    return PipelineOutcome(allowed: finalResponse.allowed, cache: finalResponse.cache, decision: decision)
}

private func networkingEvent(
    path: String,
    responsibleIdentity eventResponsibleIdentity: ProcessIdentity = webKitResponsibleIdentity,
    respond: @escaping @Sendable (Bool, Bool) -> Void
) -> FileAuthEvent {
    fileAuthEvent(
        path: path,
        processPath: networkingProcessPath,
        teamID: appleTeamID,
        signingID: networkingSigningID,
        accessKind: .read,
        responsibleIdentity: eventResponsibleIdentity,
        respond: respond
    )
}

@Suite("FileAuthPipeline responsible process", .serialized)
struct FileAuthPipelineResponsibleProcessTests {

    @Test("Networking event is denied when its responsible process is not allowed on the protected path")
    func networkingDeniedForDisallowedResponsibleProcess() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        processTree.recordsByIdentity = [webKitResponsibleIdentity: responsibleRecord(signingID: "com.example.tool", teamID: "TEAM123")]

        let outcome = runPipeline(processTree: processTree, rules: [safariOnlyRule()]) { networkingEvent(path: "/protected/file", respond: $0) }

        #expect(outcome.allowed == false)
    }

    @Test("Networking event is allowed when its responsible process is allowed on the protected path")
    func networkingAllowedForAllowedResponsibleProcess() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        let safari = responsibleRecord(signingID: "com.apple.Safari", teamID: appleTeamID)
        processTree.recordsByIdentity = [webKitResponsibleIdentity: safari]

        let outcome = runPipeline(processTree: processTree, rules: [safariOnlyRule()]) { networkingEvent(path: "/protected/file", respond: $0) }

        #expect(outcome.allowed == true)
        #expect(outcome.decision.checkedProcess == .responsible(ProcessFacts(processPath: safari.path, teamID: appleTeamID, signingID: "com.apple.Safari")))
    }

    @Test("Networking event is denied when the responsible process has no record")
    func networkingDeniedForMissingResponsibleRecord() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]

        let outcome = runPipeline(processTree: processTree, rules: [safariOnlyRule()]) { networkingEvent(path: "/protected/file", respond: $0) }

        #expect(outcome.allowed == false)
        #expect(outcome.decision.checkedProcess == .unknownResponsible)
    }

    @Test("Networking event is denied when the responsible identity is the process itself")
    func networkingDeniedWhenResponsibleIsItself() {
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        processTree.recordsByIdentity = [identity(): responsibleRecord(signingID: "com.apple.Safari", teamID: appleTeamID, identity: identity())]

        let outcome = runPipeline(processTree: processTree, rules: [safariOnlyRule()]) {
            networkingEvent(path: "/protected/file", responsibleIdentity: identity(), respond: $0)
        }

        #expect(outcome.allowed == false)
        #expect(outcome.decision.checkedProcess == .unknownResponsible)
    }

    @Test("slow path checks the responsible ancestors of a Networking event", arguments: [AncestryOutcome.matching, .mismatching])
    func slowPathUsesResponsibleAncestors(outcome: AncestryOutcome) {
        let launcher = AncestorInfo(path: "/Applications/Launcher.app/Contents/MacOS/Launcher", teamID: "LAUNCH1234", signingID: "com.example.launcher")
        let stranger = AncestorInfo(path: "/usr/bin/stranger", teamID: "OTHER12345", signingID: "com.example.stranger")
        let processTree = FakePipelineProcessTree()
        processTree.ancestorsByIdentity = [identity(): []]
        processTree.recordsByIdentity = [webKitResponsibleIdentity: responsibleRecord(signingID: "com.example.browser", teamID: "BROWSE1234")]
        switch outcome {
        case .matching:
            processTree.ancestorsByIdentity = [identity(): [stranger], webKitResponsibleIdentity: [launcher]]
        case .mismatching:
            processTree.ancestorsByIdentity = [identity(): [launcher], webKitResponsibleIdentity: [stranger]]
        }
        let launcherAncestorRule = FAARule(
            protectedPathPrefix: "/protected",
            allowedAncestorSignatures: [ProcessSignature(teamID: "LAUNCH1234", signingID: "com.example.launcher")]
        )

        let pipelineOutcome = runPipeline(processTree: processTree, rules: [launcherAncestorRule]) { networkingEvent(path: "/protected/file", respond: $0) }

        #expect(pipelineOutcome.allowed == outcome.expectedAllowed)
    }

    @Test("Networking event that no rule covers is allowed without cache")
    func networkingNoRuleAppliesIsNotCached() {
        let outcome = runPipeline(processTree: FakePipelineProcessTree(), rules: [safariOnlyRule()]) { networkingEvent(path: "/unprotected/file", respond: $0) }

        #expect(outcome.allowed == true)
        #expect(outcome.cache == false)
    }

    @Test("globally allowed Networking event is allowed without cache")
    func networkingGloballyAllowedIsNotCached() {
        let allowlist = [AllowlistEntry(signingID: networkingSigningID, platformBinary: true)]

        let outcome = runPipeline(processTree: FakePipelineProcessTree(), rules: [safariOnlyRule()], allowlist: allowlist) { networkingEvent(path: "/protected/file", respond: $0) }

        #expect(outcome.allowed == true)
        #expect(outcome.cache == false)
    }

    @Test("ordinary process event that no rule covers is allowed with cache")
    func ordinaryNoRuleAppliesIsCached() {
        let outcome = runPipeline(processTree: FakePipelineProcessTree(), rules: [safariOnlyRule()]) { fileAuthEvent(path: "/unprotected/file", respond: $0) }

        #expect(outcome.allowed == true)
        #expect(outcome.cache == true)
    }

    @Test("globally allowed ordinary process event is allowed with cache")
    func ordinaryGloballyAllowedIsCached() {
        let allowlist = [AllowlistEntry(processPath: "/usr/bin/test")]

        let outcome = runPipeline(processTree: FakePipelineProcessTree(), rules: [safariOnlyRule()], allowlist: allowlist) { fileAuthEvent(path: "/protected/file", respond: $0) }

        #expect(outcome.allowed == true)
        #expect(outcome.cache == true)
    }
}

// MARK: - MovedEntryKind

@Suite("MovedEntryKind")
struct MovedEntryKindTests {
    @Test("a directory source is a directory move")
    func directorySourceIsDirectoryMove() {
        #expect(MovedEntryKind(fileModes: [S_IFDIR | 0o755]) == .directory)
    }

    @Test("a regular file source moves no directory")
    func regularFileSourceMovesNoDirectory() {
        #expect(MovedEntryKind(fileModes: [S_IFREG | 0o644]) == .noDirectory)
    }

    @Test("a symbolic link to a directory moves no directory")
    func symbolicLinkMovesNoDirectory() {
        #expect(MovedEntryKind(fileModes: [S_IFLNK | 0o755]) == .noDirectory)
    }

    @Test("a regular file swapped with an existing directory is a directory move")
    func fileSwappedWithDirectoryIsDirectoryMove() {
        #expect(MovedEntryKind(fileModes: [S_IFREG | 0o644, S_IFDIR | 0o755]) == .directory)
    }

    @Test("an event that moves no entry moves no directory")
    func noFileModesMovesNoDirectory() {
        #expect(MovedEntryKind(fileModes: []) == .noDirectory)
    }
}

// MARK: - FileAuthEvent.reach

@Suite("FileAuthEvent.reach")
struct FileAuthEventReachTests {
    private static let movingOperations: [FileOperation] = [.rename, .clone, .copyfile]
    private static let nonMovingOperations: [FileOperation] = [.open, .unlink, .link, .create, .truncate, .readdir, .exchangedata]

    @Test("the reach partitions cover every operation once")
    func reachPartitionsCoverEveryOperation() {
        let partitioned = Self.movingOperations + Self.nonMovingOperations
        #expect(partitioned.count == FileOperation.allCases.count)
        #expect(Set(partitioned) == Set(FileOperation.allCases))
    }

    @Test("a directory move or copy reaches the subtree", arguments: movingOperations)
    func directoryMoveReachesSubtree(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/a", secondaryPath: "/b", movedEntryKind: .directory) { _, _ in }
        #expect(event.reach == .subtree)
    }

    @Test("a move or copy of a non-directory reaches only its paths", arguments: movingOperations)
    func nonDirectoryMoveReachesSinglePath(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/a", secondaryPath: "/b", movedEntryKind: .noDirectory) { _, _ in }
        #expect(event.reach == .singlePath)
    }

    @Test("an operation that moves nothing reaches only its paths", arguments: nonMovingOperations)
    func nonMovingOperationReachesSinglePath(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/a", secondaryPath: "/b", movedEntryKind: .directory) { _, _ in }
        #expect(event.reach == .singlePath)
    }
}

// MARK: - FileAuthEvent.bundleWritePaths

@Suite("FileAuthEvent.bundleWritePaths")
struct FileAuthEventBundleWritePathsTests {
    private static let copyOperations: [FileOperation] = [.clone, .copyfile]
    private static let twoPathWriteOperations: [FileOperation] = [.rename, .link, .exchangedata]
    private static let singlePathWriteOperations: [FileOperation] = [.open, .unlink, .create, .truncate, .readdir]

    @Test("the write partitions cover every operation once")
    func writePartitionsCoverEveryOperation() {
        let partitioned = Self.copyOperations + Self.twoPathWriteOperations + Self.singlePathWriteOperations
        #expect(partitioned.count == FileOperation.allCases.count)
        #expect(Set(partitioned) == Set(FileOperation.allCases))
    }

    @Test("a read writes no path for any operation", arguments: FileOperation.allCases)
    func readWritesNoPathForAnyOperation(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/source", secondaryPath: "/destination", movedEntryKind: .noDirectory, accessKind: .read) { _, _ in }
        #expect(event.bundleWritePaths.isEmpty)
    }

    @Test("a copy writes its destination", arguments: copyOperations)
    func copyWritesDestination(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/source", secondaryPath: "/destination", movedEntryKind: .noDirectory) { _, _ in }
        #expect(event.bundleWritePaths == ["/destination"])
    }

    @Test("a move, link or exchange writes its source and its destination", arguments: twoPathWriteOperations)
    func twoPathWriteWritesBothPaths(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/source", secondaryPath: "/destination", movedEntryKind: .noDirectory) { _, _ in }
        #expect(event.bundleWritePaths == ["/source", "/destination"])
    }

    @Test("a single-path write writes its primary path", arguments: singlePathWriteOperations)
    func singlePathWriteWritesPrimaryPath(operation: FileOperation) {
        let event = directoryOperationEvent(operation: operation, path: "/source", secondaryPath: nil, movedEntryKind: .noDirectory) { _, _ in }
        #expect(event.bundleWritePaths == ["/source"])
    }

}


// Bundle protection turned off, so these tests cover the FAA rules only.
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
