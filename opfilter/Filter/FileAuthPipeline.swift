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
    let rules: [FAARule]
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
    private let rulesProvider: @Sendable () -> [FAARule]
    private let allowlistProvider: @Sendable () -> [AllowlistEntry]
    private let ancestorAllowlistProvider: @Sendable () -> [AncestorAllowlistEntry]
    private let postRespondHandler: @Sendable (FileAuthEvent, PolicyDecision, [AncestorInfo], UInt64) -> Void
    private let authorizationGate: AuthorizationGate
    private let authorizationHandler: @Sendable (FileAuthEvent, [AuthorizationSessionRequirement], AuthorizationSubject) -> Void
    private let shadowEnabled: @Sendable () -> Bool
    private let shadowSubmit: @Sendable (CELShadowSubmission) -> Void
    private let hotPathQueue: DispatchQueue
    private let slowWorkerQueue: DispatchQueue
    private let slowWorkerSemaphore: DispatchSemaphore
    private let eventSignal: DispatchSemaphore
    private let slowSignal: DispatchSemaphore
    private let metricsStorage: OSAllocatedUnfairLock<PipelineMetrics>
    private let runState = OSAllocatedUnfairLock(initialState: PipelineRunState.running)
    private let bundleProtectionEvaluator: BundleProtectionEvaluator
    private let policyGeneration: PolicyGeneration
    private let policySubjectFactory: PolicySubjectFactory

    init(
        processTree: ProcessTreeProtocol,
        rulesProvider: @escaping @Sendable () -> [FAARule],
        allowlistProvider: @escaping @Sendable () -> [AllowlistEntry],
        ancestorAllowlistProvider: @escaping @Sendable () -> [AncestorAllowlistEntry],
        postRespond: @escaping @Sendable (FileAuthEvent, PolicyDecision, [AncestorInfo], UInt64) -> Void,
        authorizationGate: AuthorizationGate = AuthorizationGate(now: Date.init),
        authorizationHandler: @escaping @Sendable (FileAuthEvent, [AuthorizationSessionRequirement], AuthorizationSubject) -> Void,
        eventBufferCapacity: Int = 1024,
        slowQueueCapacity: Int = 256,
        hotPathQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.hot", qos: .userInteractive),
        slowWorkerQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.slow", qos: .userInitiated, attributes: .concurrent),
        slowWorkerSemaphore: DispatchSemaphore = DispatchSemaphore(value: 2),
        eventSignal: DispatchSemaphore = DispatchSemaphore(value: 0),
        slowSignal: DispatchSemaphore = DispatchSemaphore(value: 0),
        shadowEnabled: @escaping @Sendable () -> Bool,
        shadowSubmit: @escaping @Sendable (CELShadowSubmission) -> Void,
        bundleProtectionEvaluator: BundleProtectionEvaluator,
        policyGeneration: PolicyGeneration = PolicyGeneration()
    ) {
        self.eventBuffer = BoundedQueue(capacity: eventBufferCapacity)
        self.slowQueue = BoundedQueue(capacity: slowQueueCapacity)
        self.processTree = processTree
        self.rulesProvider = rulesProvider
        self.allowlistProvider = allowlistProvider
        self.ancestorAllowlistProvider = ancestorAllowlistProvider
        self.postRespondHandler = postRespond
        self.authorizationGate = authorizationGate
        self.authorizationHandler = authorizationHandler
        self.shadowEnabled = shadowEnabled
        self.shadowSubmit = shadowSubmit
        self.hotPathQueue = hotPathQueue
        self.slowWorkerQueue = slowWorkerQueue
        self.slowWorkerSemaphore = slowWorkerSemaphore
        self.eventSignal = eventSignal
        self.slowSignal = slowSignal
        self.metricsStorage = OSAllocatedUnfairLock(initialState: PipelineMetrics())
        self.bundleProtectionEvaluator = bundleProtectionEvaluator
        self.policyGeneration = policyGeneration
        self.policySubjectFactory = PolicySubjectFactory(processTree: processTree)
    }

    // MARK: - Lifecycle

    func start() {
        hotPathQueue.async { [weak self] in
            self?.hotPathLoop()
        }
        slowWorkerQueue.async { [weak self] in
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
            respondToDroppedEvent(event, rules: rulesProvider(), allowlist: allowlistProvider())
        }
    }

    // A dropped event gets no policy check. An event that a rule or bundle
    // protection covers is denied, so a full queue never allows a protected
    // operation (GHSA-6895-3p2c-rjr8). Other events are allowed.
    private func respondToDroppedEvent(_ event: FileAuthEvent, rules: [FAARule], allowlist: [AllowlistEntry]) {
        let decision = droppedEventDecision(for: event, rules: rules, allowlist: allowlist)
        event.respond(decision.isAllowed, false)
        let ancestors = processTree.ancestors(of: event.processIdentity)
        postRespondHandler(event, decision, ancestors, 0)
    }

    private func droppedEventDecision(for event: FileAuthEvent, rules: [FAARule], allowlist: [AllowlistEntry]) -> PolicyDecision {
        if isGloballyAllowed(allowlist: allowlist, processPath: event.processPath, signingID: event.signingID, teamID: event.teamID) {
            return .globallyAllowed
        }
        if let bundlePath = writtenBundlePath(of: event) {
            return droppedEventDenial(ruleID: BundleProtectionEvaluator.sentinelRuleID, ruleName: bundlePath, ruleSource: .builtin)
        }
        switch classifyPaths(event.path, secondaryPath: event.secondaryPath, reach: event.reach, rules: rules) {
        case .noRuleApplies:
            return .noRuleApplies
        case .processLevelOnly(let matchingRule), .ancestryRequired(let matchingRule):
            return droppedEventDenial(ruleID: matchingRule.id, ruleName: matchingRule.protectedPathPrefix, ruleSource: matchingRule.source)
        }
    }

    private func writtenBundlePath(of event: FileAuthEvent) -> String? {
        event.bundleWritePaths
            .first(where: bundleProtectionEvaluator.isBundleWrite)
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
        let rules = rulesProvider()

        if isGloballyAllowed(allowlist: allowlist, processPath: event.processPath, signingID: event.signingID, teamID: event.teamID) {
            policyGeneration.respondAllow(to: event, cacheable: allowIsCacheable(for: event, rules: rules), decidedAt: policySnapshot)
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            let ancestors = processTree.ancestors(of: event.processIdentity)
            postRespondHandler(event, .globallyAllowed, ancestors, 0)
            submitToShadowIfRuleApplies(event, rules: rules)
            return
        }

        if event.bundleWritePaths.contains(where: bundleProtectionEvaluator.isBundleWrite) {
            enqueueForSlowPath(SlowWorkItem(
                fileEvent: event,
                rules: rules,
                allowlist: allowlist,
                ancestorAllowlist: ancestorAllowlist
            ))
            return
        }

        let classification = classifyPaths(event.path, secondaryPath: event.secondaryPath, reach: event.reach, rules: rules)

        switch classification {
        case .noRuleApplies:
            policyGeneration.respondAllow(to: event, cacheable: allowIsCacheable(for: event, rules: rules), decidedAt: policySnapshot)
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            let ancestors = processTree.ancestors(of: event.processIdentity)
            postRespondHandler(event, .noRuleApplies, ancestors, 0)

        case .processLevelOnly where ancestorAllowlist.isEmpty:
            let responsibleRecord = policySubjectFactory.responsibleRecord(of: event)
            let decision = evaluateAccess(
                rules: rules, allowlist: allowlist, ancestorAllowlist: [],
                path: event.path, secondaryPath: event.secondaryPath, reach: event.reach,
                subject: policySubjectFactory.policySubject(for: event, ancestors: [], responsibleRecord: responsibleRecord, responsibleAncestors: []),
                accessKind: event.accessKind
            )
            let hotAncestors = processTree.ancestors(of: event.processIdentity)
            if handleDecisionWithAuthorization(decision, event: event, ancestors: hotAncestors, dwellNanoseconds: 0) {
                metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
                submitToShadow(event, rules: rules)
                return
            }
            event.respond(decision.isAllowed, false)
            metricsStorage.withLock { $0.hotPathRespondedCount += 1 }
            postRespondHandler(event, decision, hotAncestors, 0)
            submitToShadow(event, rules: rules)

        case .processLevelOnly, .ancestryRequired:
            enqueueForSlowPath(SlowWorkItem(
                fileEvent: event,
                rules: rules,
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
            respondToDroppedEvent(event, rules: workItem.rules, allowlist: workItem.allowlist)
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

        let faaDecision = evaluateAccess(
            rules: workItem.rules,
            allowlist: workItem.allowlist,
            ancestorAllowlist: workItem.ancestorAllowlist,
            path: event.path,
            secondaryPath: event.secondaryPath,
            reach: event.reach,
            subject: policySubjectFactory.policySubject(
                for: event,
                ancestors: ancestors,
                responsibleRecord: responsibleRecord,
                responsibleAncestors: policySubjectFactory.responsibleAncestors(of: responsibleRecord)
            ),
            accessKind: event.accessKind
        )
        let decision = combinedDecision(
            bundleDecision: bundleProtectionDecision(for: event, ancestors: ancestors),
            faaDecision: faaDecision
        )

        let logAncestors = processTree.ancestors(of: event.processIdentity)
        if handleDecisionWithAuthorization(decision, event: event, ancestors: logAncestors, dwellNanoseconds: dwellNanoseconds) {
            submitToShadowIfRuleApplies(event, rules: workItem.rules)
            return
        }
        event.respond(decision.isAllowed, false)
        postRespondHandler(event, decision, logAncestors, dwellNanoseconds)
        submitToShadowIfRuleApplies(event, rules: workItem.rules)
    }

    // MARK: - CEL shadow submission

    // Shadow submission runs only after the pipeline responds or hands the
    // event to the authorization handler, so it adds no work before respond.
    // A bundle write reaches the slow path without a path classification,
    // so the slow path classifies the paths after respond.
    private func submitToShadowIfRuleApplies(_ event: FileAuthEvent, rules: [FAARule]) {
        guard shadowEnabled() else { return }
        let classification = classifyPaths(event.path, secondaryPath: event.secondaryPath, reach: event.reach, rules: rules)
        if case .noRuleApplies = classification { return }
        shadowSubmit(CELShadowSubmission(event: event, rules: rules))
    }

    private func submitToShadow(_ event: FileAuthEvent, rules: [FAARule]) {
        guard shadowEnabled() else { return }
        shadowSubmit(CELShadowSubmission(event: event, rules: rules))
    }

    // ES caches an allow per executable file and target file, and every
    // WebKit Networking process shares one executable. A cached allow given to
    // one service process would also skip the rule check for the next one,
    // whose responsible process can be a different app.
    private func allowIsCacheable(for event: FileAuthEvent, rules: [FAARule]) -> Bool {
        guard event.cachesAllowResponse else { return false }
        return !anyRuleChecksResponsibleProcess(of: event, rules: rules)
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
    private func combinedDecision(bundleDecision: PolicyDecision?, faaDecision: PolicyDecision) -> PolicyDecision {
        guard let bundleDecision else { return faaDecision }
        return moreRestrictiveDecision(bundleDecision, faaDecision)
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
