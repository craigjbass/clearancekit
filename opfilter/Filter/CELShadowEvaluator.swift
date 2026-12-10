//
//  CELShadowEvaluator.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "cel-shadow")

struct CELShadowSubmission: @unchecked Sendable {
    let event: FileAuthEvent
    let policy: EnforcedPolicy
}

final class CELShadowEvaluator: @unchecked Sendable {
    static let defaultQueueCapacity = 256
    private static let recentCompiledRulesLimit = 2

    private let policySubjectFactory: PolicySubjectFactory
    private let processTree: ProcessTreeProtocol
    private let enabledProvider: @Sendable () -> Bool
    private let buffer: CELShadowMismatchBuffer
    private let onMismatch: @Sendable (CELShadowMismatch) -> Void
    private let onCompileFailures: @Sendable ([CELShadowCompileFailure]) -> Void
    private let compileRule: @Sendable (FAARule) -> Result<CELRule, CELError>
    private let pendingSubmissions: BoundedQueue<CELShadowSubmission>
    private let serialQueue: DispatchQueue
    private let metricsStorage = OSAllocatedUnfairLock(initialState: CELShadowMetrics.zero)
    private let reportedFailuresStorage = OSAllocatedUnfairLock(initialState: [CELShadowCompileFailure]())

    // Read and written only on serialQueue.
    private var recentCompiledRules: [CELShadowCompiledRules] = []
    private var reportedRules: [FAARule]?
    private var compileReportTrigger = CELShadowCompileReportTrigger.newRulesInSubmission

    init(
        processTree: ProcessTreeProtocol,
        enabledProvider: @escaping @Sendable () -> Bool,
        buffer: CELShadowMismatchBuffer,
        onMismatch: @escaping @Sendable (CELShadowMismatch) -> Void,
        onCompileFailures: @escaping @Sendable ([CELShadowCompileFailure]) -> Void,
        compileRule: @escaping @Sendable (FAARule) -> Result<CELRule, CELError> = FAARuleTranslator.compile,
        queueCapacity: Int = CELShadowEvaluator.defaultQueueCapacity,
        queue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.cel-shadow", qos: .utility)
    ) {
        self.policySubjectFactory = PolicySubjectFactory(processTree: processTree)
        self.processTree = processTree
        self.enabledProvider = enabledProvider
        self.buffer = buffer
        self.onMismatch = onMismatch
        self.onCompileFailures = onCompileFailures
        self.compileRule = compileRule
        self.pendingSubmissions = BoundedQueue(capacity: queueCapacity)
        self.serialQueue = DispatchQueue(label: "uk.craigbass.clearancekit.cel-shadow.serial", target: queue)
    }

    // MARK: - Submit

    func submit(_ submission: CELShadowSubmission) {
        guard enabledProvider() else { return }
        switch pendingSubmissions.tryEnqueue(submission) {
        case .enqueued:
            serialQueue.async { [weak self] in
                self?.evaluateNextSubmission()
            }
        case .full:
            metricsStorage.withLock { $0.shadowDropCount += 1 }
        }
    }

    // With the flag off, the evaluator compiles nothing. It forgets the last
    // policy load, so the first submission after the flag turns on reports the
    // failures of the rules that it carries.
    func policyChanged(_ rules: [FAARule]) {
        guard enabledProvider() else {
            serialQueue.async { [weak self] in
                self?.forgetReportedPolicy()
            }
            return
        }
        serialQueue.async { [weak self] in
            self?.loadPolicy(rules)
        }
    }

    func waitForPendingWork() {
        serialQueue.sync {}
    }

    // MARK: - Read state

    func shadowMetrics() -> CELShadowMetrics {
        metricsStorage.withLock { $0 }
    }

    func compileFailures() -> [CELShadowCompileFailure] {
        reportedFailuresStorage.withLock { $0 }
    }

    // MARK: - Evaluation

    // The pipeline submits without a path classification, so the evaluator
    // classifies here, off the AUTH path, and skips events that no FAARule
    // covers. The current engine side is checkFAAPolicy over the FAARules, so an
    // event that only a CEL rule covers has nothing to compare and is counted.
    private func evaluateNextSubmission() {
        guard let submission = pendingSubmissions.dequeue() else { return }
        switch coverage(of: submission) {
        case .noRule:
            return
        case .celRuleOnly:
            metricsStorage.withLock { $0.shadowCELOnlyCount += 1 }
            return
        case .faaRule:
            compare(submission)
        }
    }

    private func compare(_ submission: CELShadowSubmission) {
        let rules = submission.policy.rules
        let compiledRules = compiledRules(forSubmitted: rules)
        let event = submission.event
        let subject = policySubject(for: event)

        let clock = ContinuousClock()
        let currentEngineStart = clock.now
        let currentDecision = checkFAAPolicy(
            rules: rules,
            path: event.path,
            secondaryPath: event.secondaryPath,
            reach: event.reach,
            subject: subject,
            accessKind: event.accessKind
        )
        let currentEngineElapsed = currentEngineStart.duration(to: clock.now)
        let request = CELEventBinding.request(for: PolicyQuery(event: event, subject: subject, allowCacheScope: .notCached))
        let start = clock.now
        let celDecision = compiledRules.policy.decide(request)
        let elapsed = start.duration(to: clock.now)

        let comparison = CELShadowComparison(currentDecision: currentDecision, celDecision: celDecision)
        metricsStorage.withLock { metrics in
            metrics.shadowEvaluatedCount += 1
            metrics.shadowEvaluationNanoseconds += elapsed.wholeNanoseconds
            metrics.currentEngineEvaluationNanoseconds += currentEngineElapsed.wholeNanoseconds
            metrics.activeRuleCount = UInt64(rules.count)
            if comparison.celDecisionKind == .error { metrics.shadowErrorCount += 1 }
            if comparison.isMismatch { metrics.shadowMismatchCount += 1 }
        }
        guard comparison.isMismatch else { return }
        recordMismatch(comparison, submission: submission, subject: subject, compiledRules: compiledRules)
    }

    private func coverage(of submission: CELShadowSubmission) -> CELShadowCoverage {
        let event = submission.event
        let faaClassification = classifyPaths(event.path, secondaryPath: event.secondaryPath, reach: event.reach, rules: submission.policy.rules)
        guard case .noRuleApplies = faaClassification else { return .faaRule }
        guard case .cel(let deciding, _) = submission.policy else { return .noRule }
        let celClassification = deciding.classify(path: event.path, secondaryPath: event.secondaryPath, reach: event.reach)
        guard case .noRuleApplies = celClassification else { return .celRuleOnly }
        return .noRule
    }

    // The current engine and the CEL engine receive the same facts: ancestry is
    // read one time here, before either engine runs.
    private func policySubject(for event: FileAuthEvent) -> PolicySubject {
        let ancestors = processTree.ancestors(of: event.processIdentity)
        let responsibleRecord = policySubjectFactory.responsibleRecord(of: event)
        return policySubjectFactory.policySubject(
            for: event,
            ancestors: ancestors,
            responsibleRecord: responsibleRecord,
            responsibleAncestors: policySubjectFactory.responsibleAncestors(of: responsibleRecord)
        )
    }

    // MARK: - Compilation

    // A policy load is the newest rule array. After the first policy load, only
    // a policy load reports compile failures, because a submission can carry an
    // older array that a slow-path item took before the load.
    private func loadPolicy(_ rules: [FAARule]) {
        compileReportTrigger = .policyLoad
        let lookup = cachedOrCompiledRules(for: rules)
        guard rules != reportedRules else { return }
        reportCompileFailures(of: lookup.compiledRules)
    }

    private func forgetReportedPolicy() {
        compileReportTrigger = .newRulesInSubmission
        reportedRules = nil
        recentCompiledRules = []
    }

    private func compiledRules(forSubmitted rules: [FAARule]) -> CELShadowCompiledRules {
        let lookup = cachedOrCompiledRules(for: rules)
        guard case .newRulesInSubmission = compileReportTrigger,
              case .compiled = lookup.origin,
              rules != reportedRules else { return lookup.compiledRules }
        reportCompileFailures(of: lookup.compiledRules)
        return lookup.compiledRules
    }

    // Two entries keep the old and the new rule array during a policy change,
    // when slow-path items carry the old array and hot-path items the new one.
    private func cachedOrCompiledRules(for rules: [FAARule]) -> CELShadowCompiledRulesLookup {
        if let cached = recentCompiledRules.first(where: { $0.rules == rules }) {
            return CELShadowCompiledRulesLookup(compiledRules: cached, origin: .cache)
        }
        let compiled = compile(rules)
        recentCompiledRules = Array(([compiled] + recentCompiledRules).prefix(Self.recentCompiledRulesLimit))
        return CELShadowCompiledRulesLookup(compiledRules: compiled, origin: .compiled)
    }

    private func reportCompileFailures(of compiledRules: CELShadowCompiledRules) {
        reportedRules = compiledRules.rules
        reportedFailuresStorage.withLock { $0 = compiledRules.failures }
        metricsStorage.withLock { $0.shadowCompileFailureCount = UInt64(compiledRules.failures.count) }
        for failure in compiledRules.failures {
            logger.error("CEL-SHADOW-COMPILE-FAILURE rule=\(failure.ruleID.uuidString, privacy: .public) stage=\(failure.stage.rawValue, privacy: .public) error=\(failure.errorText, privacy: .public)")
        }
        onCompileFailures(compiledRules.failures)
    }

    private func compile(_ rules: [FAARule]) -> CELShadowCompiledRules {
        var celRules: [CELRule] = []
        var sourcesByRuleID: [UUID: CELShadowRuleSources] = [:]
        var failures: [CELShadowCompileFailure] = []
        for rule in rules {
            switch compileRule(rule) {
            case .success(let celRule):
                celRules.append(celRule)
                sourcesByRuleID[celRule.id] = CELShadowRuleSources(celRule)
            case .failure(let error):
                failures.append(CELShadowCompileFailure(
                    ruleID: rule.id,
                    rulePath: rule.protectedPathPrefix,
                    stage: CELShadowCompileStage(compileError: error),
                    errorText: String(describing: error)
                ))
            }
        }
        return CELShadowCompiledRules(
            rules: rules,
            policy: CELPolicy(rules: celRules),
            sourcesByRuleID: sourcesByRuleID,
            failures: failures
        )
    }

    // MARK: - Mismatch record

    private func recordMismatch(
        _ comparison: CELShadowComparison,
        submission: CELShadowSubmission,
        subject: PolicySubject,
        compiledRules: CELShadowCompiledRules
    ) {
        guard let ruleID = comparison.ruleID,
              let rule = submission.policy.rules.first(where: { $0.id == ruleID }) else { return }
        let event = submission.event
        let sources = compiledRules.sourcesByRuleID[rule.id] ?? .ruleFailedToCompile
        let processSignature = ProcessSignature(teamID: subject.process.teamID, signingID: subject.process.signingID).description
        let responsible = CELShadowResponsibleDescription(subject.responsibleProcess)
        let mismatch = CELShadowMismatch(
            timestamp: Date(),
            correlationID: event.correlationID,
            ruleID: rule.id,
            rulePathPattern: rule.protectedPathPrefix,
            ruleSource: rule.source.rawValue,
            currentDecisionKind: comparison.currentDecisionKind,
            celDecisionKind: comparison.celDecisionKind,
            celError: comparison.celErrorText,
            operation: event.operation.rawValue,
            accessKind: event.accessKind.rawValue,
            path: event.path,
            secondaryPath: event.secondaryPath,
            processPath: subject.process.processPath,
            processSignature: processSignature,
            responsibleProcessPath: responsible.path,
            responsibleProcessSignature: responsible.signature,
            celAppliesSource: sources.appliesCondition,
            celEvaluationSource: sources.evaluation
        )
        logger.notice("CEL-SHADOW-MISMATCH cid=\(event.correlationID.uuidString, privacy: .public) rule=\(rule.id.uuidString, privacy: .public) current=\(comparison.currentDecisionKind.rawValue, privacy: .public) cel=\(comparison.celDecisionKind.rawValue, privacy: .public) operation=\(event.operation.rawValue, privacy: .public) access=\(event.accessKind.rawValue, privacy: .public) signature=\(processSignature, privacy: .public) path=\(event.path, privacy: .private(mask: .hash))")
        buffer.append(mismatch)
        onMismatch(mismatch)
    }

}

// MARK: - Supporting types

private enum CELShadowCoverage {
    case noRule
    case celRuleOnly
    case faaRule
}

private struct CELShadowCompiledRules {
    let rules: [FAARule]
    let policy: CELPolicy
    let sourcesByRuleID: [UUID: CELShadowRuleSources]
    let failures: [CELShadowCompileFailure]
}

private struct CELShadowCompiledRulesLookup {
    enum Origin {
        case cache
        case compiled
    }

    let compiledRules: CELShadowCompiledRules
    let origin: Origin
}

private enum CELShadowCompileReportTrigger {
    case newRulesInSubmission
    case policyLoad
}

// The sources are truncated one time per compiled rule array, so every
// mismatch record of a rule shares one bounded string. A rule that failed to
// compile has no source: the compile failure list names the rule.
private struct CELShadowRuleSources {
    static let ruleFailedToCompile = CELShadowRuleSources(appliesCondition: nil, evaluation: nil)

    let appliesCondition: String?
    let evaluation: String?

    private init(appliesCondition: String?, evaluation: String?) {
        self.appliesCondition = appliesCondition
        self.evaluation = evaluation
    }

    init(_ celRule: CELRule) {
        appliesCondition = celRule.appliesCondition.map { CELShadowMismatch.truncatedSource($0.source) }
        evaluation = CELShadowMismatch.truncatedSource(celRule.evaluation.source)
    }
}

private struct CELShadowResponsibleDescription {
    private static let unknown = "unknown"

    let path: String
    let signature: String

    init(_ responsibleProcess: ResponsibleProcess) {
        switch responsibleProcess {
        case .known(let facts):
            path = facts.processPath
            signature = ProcessSignature(teamID: facts.teamID, signingID: facts.signingID).description
        case .unknown:
            path = Self.unknown
            signature = Self.unknown
        }
    }
}

private struct CELShadowComparison {
    let currentDecisionKind: CELShadowDecisionKind
    let celDecisionKind: CELShadowDecisionKind
    let celErrorText: String?
    private let currentRuleID: UUID?
    private let celRuleID: UUID?

    init(currentDecision: PolicyDecision, celDecision: CELPolicyDecision) {
        currentDecisionKind = CELShadowDecisionKind(currentDecision)
        currentRuleID = currentDecision.matchedRuleID
        switch celDecision.summary {
        case .noRuleApplies:
            celDecisionKind = .noRuleApplies
            celRuleID = nil
        case .decided(let decision, let ruleID):
            celDecisionKind = CELShadowDecisionKind(decision)
            celRuleID = ruleID
        case .failed(let ruleID):
            celDecisionKind = .error
            celRuleID = ruleID
        }
        celErrorText = Self.errorText(of: celDecision)
    }

    private static func errorText(of celDecision: CELPolicyDecision) -> String? {
        guard case .failed(let error, _) = celDecision else { return nil }
        return String(describing: error)
    }

    var isMismatch: Bool {
        currentDecisionKind != celDecisionKind || currentRuleID != celRuleID
    }

    var ruleID: UUID? {
        currentRuleID ?? celRuleID
    }
}

private extension CELShadowDecisionKind {
    init(_ decision: PolicyDecision) {
        switch decision {
        case .noRuleApplies:
            self = .noRuleApplies
        case .allowed, .globallyAllowed, .jailAllowed:
            self = .allowed
        case .denied, .jailDenied:
            self = .denied
        case .requiresAuthorization:
            self = .requiresAuthorization
        }
    }

    init(_ decision: CELDecision) {
        switch decision {
        case .allow: self = .allowed
        case .deny: self = .denied
        case .requireAuthorization: self = .requiresAuthorization
        }
    }
}

private extension CELShadowCompileStage {
    // FAARuleTranslator.translate cannot fail, so every compile error comes
    // from the CEL front end: the lexer and parser, the type checker or the cost model.
    init(compileError: CELError) {
        switch compileError {
        case .sourceTooLong, .unexpectedCharacter, .unterminatedString, .invalidEscape, .integerOverflow,
             .unexpectedToken, .nestingTooDeep, .expressionTooTall:
            self = .parse
        case .unknownIdentifier, .unknownField, .unknownFunction, .typeMismatch, .unsupportedFeature,
             .evaluationFailed, .internalInvariant, .wrongResultType:
            self = .typeCheck
        case .costLimitExceeded:
            self = .costLimit
        }
    }
}

private extension Duration {
    private static let nanosecondsPerSecond: Int64 = 1_000_000_000
    private static let attosecondsPerNanosecond: Int64 = 1_000_000_000

    var wholeNanoseconds: UInt64 {
        let (seconds, attoseconds) = components
        return UInt64(max(0, seconds * Self.nanosecondsPerSecond + attoseconds / Self.attosecondsPerNanosecond))
    }
}
