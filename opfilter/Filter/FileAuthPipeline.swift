//
//  FileAuthPipeline.swift
//  opfilter
//
//  2-stage pipeline for file-auth event processing:
//  Stage 1 (hot path): single serial consumer for cheap classifications
//  Stage 2 (slow path): bounded worker pool for ancestry-requiring decisions
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "pipeline")

// MARK: - SlowWorkItem

private struct SlowWorkItem: @unchecked Sendable {
    let fileEvent: FileAuthEvent
    let policy: EnforcedPolicy
    let policySnapshot: PolicySnapshot
    let allowlist: [AllowlistEntry]
    let ancestorAllowlist: [AncestorAllowlistEntry]
}

// MARK: - PipelineRunState

private enum PipelineRunState {
    case running
    case stopped
}

// MARK: - FileAuthPipeline

final class FileAuthPipeline: @unchecked Sendable {
    private let eventBuffer: BoundedQueue<FileAuthEvent>
    private let slowQueue: BoundedQueue<SlowWorkItem>
    private let processTree: ProcessTreeProtocol
    private let policyProvider: @Sendable () -> EnforcedPolicy
    private let allowlistProvider: @Sendable () -> [AllowlistEntry]
    private let ancestorAllowlistProvider: @Sendable () -> [AncestorAllowlistEntry]
    private let postRespondHandler: @Sendable (FileAuthEvent, PolicyDecision, [AncestorInfo], UInt64) -> Void
    private let authorizationGate: AuthorizationGate
    private let authorizationHandler: @Sendable (FileAuthEvent, [AuthorizationSessionRequirement], AuthorizationSubject) -> Void
    private let shadowEnabled: @Sendable () -> Bool
    private let shadowSubmit: @Sendable (CELShadowSubmission) -> Void
    private let hotPathQueue: DispatchQueue
    private let slowWorkerQueue: DispatchQueue
    private let slowDispatchQueue: DispatchQueue
    private let slowWorkerSemaphore: DispatchSemaphore
    private let eventSignal: DispatchSemaphore
    private let slowSignal: DispatchSemaphore
    private let metricsStorage: OSAllocatedUnfairLock<PipelineMetrics>
    private let runState = OSAllocatedUnfairLock(initialState: PipelineRunState.running)
    private let bundleProtectionEvaluator: BundleProtectionEvaluator
    private let auditLogAllowDecisionsProvider: @Sendable () -> AuditLogAllowDecisions
    private let policyGeneration: PolicyGeneration
    private let policySubjectFactory: PolicySubjectFactory

    init(
        processTree: ProcessTreeProtocol,
        policyProvider: @escaping @Sendable () -> EnforcedPolicy,
        allowlistProvider: @escaping @Sendable () -> [AllowlistEntry],
        ancestorAllowlistProvider: @escaping @Sendable () -> [AncestorAllowlistEntry],
        postRespond: @escaping @Sendable (FileAuthEvent, PolicyDecision, [AncestorInfo], UInt64) -> Void,
        authorizationGate: AuthorizationGate = AuthorizationGate(now: Date.init),
        authorizationHandler: @escaping @Sendable (FileAuthEvent, [AuthorizationSessionRequirement], AuthorizationSubject) -> Void,
        eventBufferCapacity: Int = 1024,
        slowQueueCapacity: Int = 256,
        hotPathQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.hot", qos: .userInteractive),
        slowWorkerQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.slow", qos: .userInitiated, attributes: .concurrent),
        slowDispatchQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.slow-dispatch", qos: .userInitiated),
        slowWorkerSemaphore: DispatchSemaphore = DispatchSemaphore(value: 2),
        eventSignal: DispatchSemaphore = DispatchSemaphore(value: 0),
        slowSignal: DispatchSemaphore = DispatchSemaphore(value: 0),
        shadowEnabled: @escaping @Sendable () -> Bool,
        shadowSubmit: @escaping @Sendable (CELShadowSubmission) -> Void,
        bundleProtectionEvaluator: BundleProtectionEvaluator,
        auditLogAllowDecisionsProvider: @escaping @Sendable () -> AuditLogAllowDecisions,
        policyGeneration: PolicyGeneration = PolicyGeneration()
    ) {
        self.eventBuffer = BoundedQueue(capacity: eventBufferCapacity)
        self.slowQueue = BoundedQueue(capacity: slowQueueCapacity)
        self.processTree = processTree
        self.policyProvider = policyProvider
        self.allowlistProvider = allowlistProvider
        self.ancestorAllowlistProvider = ancestorAllowlistProvider
        self.postRespondHandler = postRespond
        self.authorizationGate = authorizationGate
        self.authorizationHandler = authorizationHandler
        self.shadowEnabled = shadowEnabled
        self.shadowSubmit = shadowSubmit
        self.hotPathQueue = hotPathQueue
        self.slowWorkerQueue = slowWorkerQueue
        self.slowDispatchQueue = slowDispatchQueue
        self.slowWorkerSemaphore = slowWorkerSemaphore
        self.eventSignal = eventSignal
        self.slowSignal = slowSignal
        self.metricsStorage = OSAllocatedUnfairLock(initialState: PipelineMetrics())
        self.bundleProtectionEvaluator = bundleProtectionEvaluator
        self.auditLogAllowDecisionsProvider = auditLogAllowDecisionsProvider
        self.policyGeneration = policyGeneration
        self.policySubjectFactory = PolicySubjectFactory(processTree: processTree)
    }

    // MARK: - Lifecycle

    func start() {
        hotPathQueue.async { [weak self] in
            self?.hotPathLoop()
        }
        // The dispatch loop blocks its thread until stop(). A concurrent queue
        // gets a thread only while fewer than one busy thread per core runs at
        // its QoS or higher, so under CPU load the loop did not start for tens
        // of seconds. A serial queue gets a thread at once.
        slowDispatchQueue.async { [weak self] in
            self?.slowDispatchLoop()
        }
    }

    // Tests use stop() to release the worker threads that the loops hold.
    // Events that are still queued are not processed.
    func stop() {
        runState.withLock { $0 = .stopped }
        eventSignal.signal()
        slowSignal.signal()
        slowWorkerSemaphore.signal()
    }

    private var isStopped: Bool {
        runState.withLock { $0 == .stopped }
    }

    // MARK: - Submit

    func submit(_ event: FileAuthEvent) {
        let result = eventBuffer.tryEnqueue(event)
        switch result {
        case .enqueued:
            metricsStorage.withLock { $0.eventBufferEnqueueCount += 1 }
            eventSignal.signal()
        case .full:
            metricsStorage.withLock { $0.eventBufferDropCount += 1 }
            logger.warning("PIPELINE-DROP cid=\(event.correlationID, privacy: .public) pid=\(event.processID, privacy: .public) path=\(event.path, privacy: .private(mask: .hash)) ttdMs=\(MachTime.millisecondsToDeadline(event.deadline))")
            respondToDroppedEvent(event, policy: policyProvider(), allowlist: allowlistProvider())
        }
    }

    // A dropped event gets no policy check. An event that a rule or bundle
    // protection covers is denied, so a full queue never allows a protected
    // operation (GHSA-6895-3p2c-rjr8). Other events are allowed.
    private func respondToDroppedEvent(_ event: FileAuthEvent, policy: EnforcedPolicy, allowlist: [AllowlistEntry]) {
        let decision = droppedEventDecision(for: event, policy: policy, allowlist: allowlist)
        event.respond(decision.isAllowed, false)
        let ancestors = processTree.ancestors(of: event.processIdentity)
        postRespondHandler(event, decision, ancestors, 0)
    }

    private func droppedEventDecision(for event: FileAuthEvent, policy: EnforcedPolicy, allowlist: [AllowlistEntry]) -> PolicyDecision {
        if isGloballyAllowed(allowlist: allowlist, processPath: event.processPath, signingID: event.signingID, teamID: event.teamID) {
            return .globallyAllowed
        }
        if let bundlePath = writtenBundlePath(of: event) {
            return droppedEventDenial(ruleID: BundleProtectionEvaluator.sentinelRuleID, ruleName: bundlePath, ruleSource: .builtin)
        }
        switch policy.classify(path: event.path, secondaryPath: event.secondaryPath, reach: event.reach) {
        case .noRuleApplies:
            return .noRuleApplies
        case .processLevelOnly(let matchingRule), .ancestryRequired(let matchingRule):
            return droppedEventDenial(ruleID: matchingRule.id, ruleName: matchingRule.name, ruleSource: matchingRule.source)
        }
    }

    private func writtenBundlePath(of event: FileAuthEvent) -> String? {
        event.bundleWritePaths
            .first(where: bundleProtectionEvaluator.isInBundleScope)
            .flatMap(BundlePath.extract)
    }

    private func droppedEventDenial(ruleID: UUID, ruleName: String, ruleSource: RuleSource) -> PolicyDecision {
        .denied(
            ruleID: ruleID,
            ruleName: ruleName,
            ruleSource: ruleSource,
            allowedCriteria: Self.droppedEventCriteria,
            checkedProcess: .itself
        )
    }

    private static let droppedEventCriteria = "no policy check: event queue full"

    // MARK: - Metrics

    func metrics() -> PipelineMetrics {
        metricsStorage.withLock { $0 }
    }

    // MARK: - Hot path

    private func hotPathLoop() {
        while true {
            eventSignal.wait()
            guard !isStopped else { return }
            guard let event = eventBuffer.dequeue() else { continue }
            processHotPath(event)
        }
    }

    private func processHotPath(_ event: FileAuthEvent) {
        metricsStorage.withLock { $0.hotPathProcessedCount += 1 }

        let policySnapshot = policyGeneration.snapshot()
        let allowlist = allowlistProvider()
        let ancestorAllowlist = ancestorAllowlistProvider()
        let policy = policyProvider()

        if isGloballyAllowed(allowlist: allowlist, processPath: event.processPath, signingID: event.signingID, teamID: event.teamID) {
            policyGeneration.respondAllow(to: event, cacheable: allowIsCacheable(for: event, policy: policy), decidedAt: policySnapshot)
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            let ancestors = processTree.ancestors(of: event.processIdentity)
            postRespondHandler(event, .globallyAllowed, ancestors, 0)
            submitToShadow(event, policy: policy)
            return
        }

        if event.bundleWritePaths.contains(where: bundleProtectionEvaluator.isInBundleScope) {
            enqueueForSlowPath(SlowWorkItem(
                fileEvent: event,
                policy: policy,
                policySnapshot: policySnapshot,
                allowlist: allowlist,
                ancestorAllowlist: ancestorAllowlist
            ))
            return
        }

        let classification = policy.classify(path: event.path, secondaryPath: event.secondaryPath, reach: event.reach)

        switch classification {
        case .noRuleApplies:
            policyGeneration.respondAllow(to: event, cacheable: allowIsCacheable(for: event, policy: policy), decidedAt: policySnapshot)
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            let ancestors = processTree.ancestors(of: event.processIdentity)
            postRespondHandler(event, .noRuleApplies, ancestors, 0)

        case .processLevelOnly where ancestorAllowlist.isEmpty:
            let responsibleRecord = policySubjectFactory.responsibleRecord(of: event)
            let subject = policySubjectFactory.policySubject(for: event, ancestors: [], responsibleRecord: responsibleRecord, responsibleAncestors: [])
            let outcome = PolicyDecider.decide(
                PolicyQuery(event: event, subject: subject, allowCacheScope: ruleAllowCacheScope(for: event, policy: policy)),
                policy: policy,
                allowlist: allowlist,
                ancestorAllowlist: []
            )
            let decision = outcome.decision
            let hotAncestors = processTree.ancestors(of: event.processIdentity)
            if handleDecisionWithAuthorization(decision, event: event, ancestors: hotAncestors, dwellNanoseconds: 0) {
                metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
                submitToShadow(event, policy: policy)
                return
            }
            respond(to: event, with: decision, cacheable: ruleAllowIsCacheable(outcome), decidedAt: policySnapshot)
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            postRespondHandler(event, decision, hotAncestors, 0)
            submitToShadow(event, policy: policy)

        case .processLevelOnly, .ancestryRequired:
            enqueueForSlowPath(SlowWorkItem(
                fileEvent: event,
                policy: policy,
                policySnapshot: policySnapshot,
                allowlist: allowlist,
                ancestorAllowlist: ancestorAllowlist
            ))
        }
    }

    private func enqueueForSlowPath(_ workItem: SlowWorkItem) {
        switch slowQueue.tryEnqueue(workItem) {
        case .enqueued:
            metricsStorage.withLock { $0.slowQueueEnqueueCount += 1 }
            slowSignal.signal()
        case .full:
            let event = workItem.fileEvent
            metricsStorage.withLock { $0.slowQueueDropCount += 1 }
            logger.warning("SLOW-DROP cid=\(event.correlationID, privacy: .public) pid=\(event.processID, privacy: .public) path=\(event.path, privacy: .private(mask: .hash)) ttdMs=\(MachTime.millisecondsToDeadline(event.deadline))")
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            respondToDroppedEvent(event, policy: workItem.policy, allowlist: workItem.allowlist)
        }
    }

    // MARK: - Slow path

    private func slowDispatchLoop() {
        while true {
            slowSignal.wait()
            guard !isStopped else { return }
            slowWorkerSemaphore.wait()
            guard !isStopped else { return }
            guard let workItem = slowQueue.dequeue() else {
                slowWorkerSemaphore.signal()
                continue
            }
            slowWorkerQueue.async { [weak self] in
                self?.processSlowPath(workItem)
                self?.slowWorkerSemaphore.signal()
            }
        }
    }

    private func processSlowPath(_ workItem: SlowWorkItem) {
        metricsStorage.withLock { $0.slowPathProcessedCount += 1 }

        let event = workItem.fileEvent
        let dwellNanoseconds = waitForProcess(event.processIdentity, deadline: event.deadline)

        let ancestors = processTree.ancestors(of: event.processIdentity)
        let responsibleRecord = policySubjectFactory.responsibleRecord(of: event)

        let subject = policySubjectFactory.policySubject(
            for: event,
            ancestors: ancestors,
            responsibleRecord: responsibleRecord,
            responsibleAncestors: policySubjectFactory.responsibleAncestors(of: responsibleRecord)
        )
        let ruleOutcome = PolicyDecider.decide(
            PolicyQuery(event: event, subject: subject, allowCacheScope: ruleAllowCacheScope(for: event, policy: workItem.policy)),
            policy: workItem.policy,
            allowlist: workItem.allowlist,
            ancestorAllowlist: workItem.ancestorAllowlist
        )
        let bundleDecision = bundleProtectionDecision(for: event, ancestors: ancestors)
        let decision = combinedDecision(bundleDecision: bundleDecision, ruleDecision: ruleOutcome.decision)

        let logAncestors = processTree.ancestors(of: event.processIdentity)
        if handleDecisionWithAuthorization(decision, event: event, ancestors: logAncestors, dwellNanoseconds: dwellNanoseconds) {
            submitToShadow(event, policy: workItem.policy)
            return
        }
        let cacheable = bundleDecision == nil && ruleAllowIsCacheable(ruleOutcome)
        respond(to: event, with: decision, cacheable: cacheable, decidedAt: workItem.policySnapshot)
        postRespondHandler(event, decision, logAncestors, dwellNanoseconds)
        submitToShadow(event, policy: workItem.policy)
    }

    // MARK: - CEL shadow submission

    // Shadow submission runs only after the pipeline responds or hands the
    // event to the authorization handler, so it adds no work before respond.
    // The pipeline does not classify paths for the shadow: a global allow and
    // a bundle write reach this point without a classification, and the
    // evaluator classifies them on its own queue.
    private func submitToShadow(_ event: FileAuthEvent, policy: EnforcedPolicy) {
        guard shadowEnabled() else { return }
        shadowSubmit(CELShadowSubmission(event: event, policy: policy))
    }

    // MARK: - Cache gates

    // ES caches an allow per executable file and target file, and every
    // WebKit Networking process shares one executable. A cached allow given to
    // one service process would also skip the rule check for the next one,
    // whose responsible process can be a different app. A CEL rule can read
    // responsible for any process, so one such rule makes no allow cacheable.
    // A cached read allow inside a protected bundle is sent for every open
    // flag, so a later write by the same executable would skip bundle
    // protection.
    private func allowIsCacheable(for event: FileAuthEvent, policy: EnforcedPolicy) -> Bool {
        guard event.allowCacheScope != .notCached else { return false }
        guard policyGeneration.cacheClearHealth() == .healthy else { return false }
        guard !anyPathIsInBundleScope(of: event) else { return false }
        guard !anyRuleChecksResponsibleProcess(of: event, rules: policy.rules) else { return false }
        return !aCELRuleReadsResponsible(in: policy)
    }

    // The cheap gates run before the decision, so the policy does not run
    // the evaluation for the other access kind when the allow cannot be
    // cached. The audit setting is read last: a logged allow keeps its audit
    // line on every access.
    private func ruleAllowCacheScope(for event: FileAuthEvent, policy: EnforcedPolicy) -> CELAllowCacheScope {
        guard case .cel = policy else { return .notCached }
        let requestedScope = event.allowCacheScope
        guard requestedScope != .notCached else { return .notCached }
        guard policyGeneration.cacheClearHealth() == .healthy else { return .notCached }
        guard !anyPathIsInBundleScope(of: event) else { return .notCached }
        guard !anyRuleChecksResponsibleProcess(of: event, rules: policy.rules) else { return .notCached }
        switch auditLogAllowDecisionsProvider() {
        case .logged: return .notCached
        case .omitted: return requestedScope
        }
    }

    private func ruleAllowIsCacheable(_ outcome: PolicyOutcome) -> Bool {
        guard outcome.ruleAllowCacheability == .cacheable else { return false }
        return outcome.decision.isAllowed
    }

    private func anyPathIsInBundleScope(of event: FileAuthEvent) -> Bool {
        [event.path, event.secondaryPath]
            .compactMap { $0 }
            .contains(where: bundleProtectionEvaluator.isInBundleScope)
    }

    private func respond(to event: FileAuthEvent, with decision: PolicyDecision, cacheable: Bool, decidedAt snapshot: PolicySnapshot) {
        guard decision.isAllowed else {
            event.respond(false, false)
            return
        }
        let sentCacheable = policyGeneration.respondAllow(to: event, cacheable: cacheable, decidedAt: snapshot)
        metricsStorage.withLock {
            if sentCacheable {
                $0.ruleAllowsCached += 1
            } else {
                $0.ruleAllowsUncached += 1
            }
        }
    }

    private func aCELRuleReadsResponsible(in policy: EnforcedPolicy) -> Bool {
        guard case .cel(let deciding) = policy else { return false }
        switch deciding.responsibleUse {
        case .aCELRuleReadsResponsible: return true
        case .noCELRuleReadsResponsible: return false
        }
    }

    private func anyRuleChecksResponsibleProcess(of event: FileAuthEvent, rules: [FAARule]) -> Bool {
        let process = PolicySubjectFactory.processFacts(of: event)
        return rules.contains { $0.checksResponsibleProcess(of: process) }
    }

    private func bundleProtectionDecision(for event: FileAuthEvent, ancestors: [AncestorInfo]) -> PolicyDecision? {
        event.bundleWritePaths
            .compactMap { writtenPath in
                bundleProtectionEvaluator.evaluate(
                    accessPath: writtenPath,
                    processTeamID: event.teamID,
                    processSigningID: event.signingID,
                    processUID: event.uid,
                    ancestors: ancestors
                )
            }
            .reduce(nil) { combined, pathDecision in
                guard let combined else { return pathDecision }
                return moreRestrictiveDecision(combined, pathDecision)
            }
    }

    // The bundle decision is the first argument so that it names the matched
    // criterion in the audit log when both decisions allow.
    private func combinedDecision(bundleDecision: PolicyDecision?, ruleDecision: PolicyDecision) -> PolicyDecision {
        guard let bundleDecision else { return ruleDecision }
        return moreRestrictiveDecision(bundleDecision, ruleDecision)
    }

    /// Returns true if the decision was handled as an authorization case (either
    /// via an active session allow or by handing off to the authorization handler).
    /// Returns false if the caller should proceed with normal respond/postRespond logic.
    private func handleDecisionWithAuthorization(
        _ decision: PolicyDecision,
        event: FileAuthEvent,
        ancestors: [AncestorInfo],
        dwellNanoseconds: UInt64
    ) -> Bool {
        guard case .requiresAuthorization(let ruleID, let ruleName, let ruleSource, _, _, let identifiedProcess, _) = decision else {
            return false
        }
        let subject = authorizationSubject(for: identifiedProcess, event: event, ancestors: ancestors)
        let missingSessions = decision.authorizationSessions.filter { !hasActiveSession(for: subject, prefix: $0.rulePrefix) }
        guard missingSessions.isEmpty else {
            authorizationHandler(event, missingSessions, subject)
            return true
        }
        for session in decision.authorizationSessions {
            touchSession(for: subject, prefix: session.rulePrefix)
        }
        let sessionDecision = PolicyDecision.allowed(
            ruleID: ruleID,
            ruleName: ruleName,
            ruleSource: ruleSource,
            matchedCriterion: "authorized session",
            checkedProcess: identifiedProcess.checkedProcess
        )
        event.respond(true, false)
        postRespondHandler(event, sessionDecision, ancestors, dwellNanoseconds)
        return true
    }

    private func hasActiveSession(for subject: AuthorizationSubject, prefix: String) -> Bool {
        authorizationGate.hasActiveSession(
            teamID: subject.teamID,
            signingID: subject.signingID,
            parentPID: subject.sessionOwnerIdentity.pid,
            parentPIDVersion: subject.sessionOwnerIdentity.pidVersion,
            ancestors: subject.ancestors,
            prefix: prefix
        )
    }

    private func touchSession(for subject: AuthorizationSubject, prefix: String) {
        authorizationGate.touchSession(
            teamID: subject.teamID,
            signingID: subject.signingID,
            parentPID: subject.sessionOwnerIdentity.pid,
            parentPIDVersion: subject.sessionOwnerIdentity.pidVersion,
            ancestors: subject.ancestors,
            prefix: prefix
        )
    }

    private func authorizationSubject(
        for identifiedProcess: IdentifiedProcess,
        event: FileAuthEvent,
        ancestors: [AncestorInfo]
    ) -> AuthorizationSubject {
        switch identifiedProcess {
        case .itself:
            return AuthorizationSubject(
                checkedProcess: identifiedProcess.checkedProcess,
                processPath: event.processPath,
                teamID: event.teamID,
                signingID: event.signingID,
                processIdentity: event.processIdentity,
                sessionOwnerIdentity: ProcessIdentity(pid: event.parentPID, pidVersion: event.parentPIDVersion),
                ancestors: ancestors
            )
        case .responsible(let facts):
            return AuthorizationSubject(
                checkedProcess: identifiedProcess.checkedProcess,
                processPath: facts.processPath,
                teamID: facts.teamID,
                signingID: facts.signingID,
                processIdentity: event.responsibleIdentity,
                sessionOwnerIdentity: event.responsibleIdentity,
                ancestors: processTree.ancestors(of: event.responsibleIdentity)
            )
        }
    }

    private func waitForProcess(_ identity: ProcessIdentity, deadline: UInt64) -> UInt64 {
        let start = mach_absolute_time()
        let cutoff = MachTime.cutoff(for: deadline)
        while mach_absolute_time() < cutoff {
            guard !processTree.contains(identity: identity) else { break }
            Thread.sleep(forTimeInterval: 0.001)
        }
        return MachTime.nanoseconds(from: start, to: mach_absolute_time())
    }
}
