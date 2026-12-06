//
//  CELShadowEvaluator.swift
//  opfilter
//
//  Runs the CEL engine next to the current FAA engine after the ES response,
//  compares the two decisions and records each mismatch. The shadow stage
//  never changes a decision and never blocks the caller.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit", category: "cel-shadow")

struct CELShadowSubmission: @unchecked Sendable {
    let event: FileAuthEvent
    let rules: [FAARule]
}

final class CELShadowEvaluator: @unchecked Sendable {
    static let defaultQueueCapacity = 256

    private let policySubjectFactory: PolicySubjectFactory
    private let processTree: ProcessTreeProtocol
    private let enabledProvider: @Sendable () -> Bool
    private let buffer: CELShadowMismatchBuffer
    private let onMismatch: @Sendable (CELShadowMismatch) -> Void
    private let onCompileFailures: @Sendable ([CELShadowCompileFailure]) -> Void
    private let compileRule: @Sendable (FAARule) -> Result<CELRule, CELError>
    private let pendingSubmissions: BoundedQueue<CELShadowSubmission>
    private let queue: DispatchQueue
    private let metricsStorage = OSAllocatedUnfairLock(initialState: CELShadowMetrics.zero)
    private let compiledRulesStorage = OSAllocatedUnfairLock<CELShadowCompiledRules?>(initialState: nil)

    init(
        processTree: ProcessTreeProtocol,
        enabledProvider: @escaping @Sendable () -> Bool,
        buffer: CELShadowMismatchBuffer,
        onMismatch: @escaping @Sendable (CELShadowMismatch) -> Void,
        onCompileFailures: @escaping @Sendable ([CELShadowCompileFailure]) -> Void,
        compileRule: @escaping @Sendable (FAARule) -> Result<CELRule, CELError> = FAARuleTranslator.compile,
        queueCapacity: Int = CELShadowEvaluator.defaultQueueCapacity,
        queue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.cel-shadow", qos: .background)
    ) {
        self.policySubjectFactory = PolicySubjectFactory(processTree: processTree)
        self.processTree = processTree
        self.enabledProvider = enabledProvider
        self.buffer = buffer
        self.onMismatch = onMismatch
        self.onCompileFailures = onCompileFailures
        self.compileRule = compileRule
        self.pendingSubmissions = BoundedQueue(capacity: queueCapacity)
        self.queue = queue
    }

    // MARK: - Submit

    func submit(_ submission: CELShadowSubmission) {
        guard enabledProvider() else { return }
        switch pendingSubmissions.tryEnqueue(submission) {
        case .enqueued:
            queue.async { [weak self] in
                self?.evaluateNextSubmission()
            }
        case .full:
            metricsStorage.withLock { $0.shadowDropCount += 1 }
        }
    }

    // MARK: - Read state

    func shadowMetrics() -> CELShadowMetrics {
        metricsStorage.withLock { $0 }
    }

    func compileFailures() -> [CELShadowCompileFailure] {
        compiledRulesStorage.withLock { $0?.failures ?? [] }
    }

    // MARK: - Evaluation

    private func evaluateNextSubmission() {
        guard let submission = pendingSubmissions.dequeue() else { return }
        let compiledRules = compiledRules(for: submission.rules)
        let event = submission.event
        let subject = policySubject(for: event)

        let currentDecision = checkFAAPolicy(
            rules: submission.rules,
            path: event.path,
            secondaryPath: event.secondaryPath,
            reach: event.reach,
            subject: subject,
            accessKind: event.accessKind
        )
        let request = CELEventBinding.request(for: event, subject: subject)
        let clock = ContinuousClock()
        let start = clock.now
        let celDecision = compiledRules.policy.decide(request)
        let elapsed = start.duration(to: clock.now)

        let comparison = CELShadowComparison(currentDecision: currentDecision, celDecision: celDecision)
        metricsStorage.withLock { metrics in
            metrics.shadowEvaluatedCount += 1
            metrics.shadowEvaluationNanoseconds += elapsed.wholeNanoseconds
            if comparison.celDecisionKind == .error { metrics.shadowErrorCount += 1 }
            if comparison.isMismatch { metrics.shadowMismatchCount += 1 }
        }
        guard comparison.isMismatch else { return }
        recordMismatch(comparison, submission: submission, subject: subject, compiledRules: compiledRules)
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

    private func compiledRules(for rules: [FAARule]) -> CELShadowCompiledRules {
        if let cached = compiledRulesStorage.withLock({ $0 }), cached.rules == rules {
            return cached
        }
        let compiled = compile(rules)
        compiledRulesStorage.withLock { $0 = compiled }
        metricsStorage.withLock { $0.shadowCompileFailureCount = UInt64(compiled.failures.count) }
        for failure in compiled.failures {
            logger.error("CEL-SHADOW-COMPILE-FAILURE rule=\(failure.ruleID.uuidString, privacy: .public) stage=\(failure.stage, privacy: .public) error=\(failure.errorText, privacy: .public)")
        }
        onCompileFailures(compiled.failures)
        return compiled
    }

    private func compile(_ rules: [FAARule]) -> CELShadowCompiledRules {
        var celRules: [CELRule] = []
        var failures: [CELShadowCompileFailure] = []
        for rule in rules {
            switch compileRule(rule) {
            case .success(let celRule):
                celRules.append(celRule)
            case .failure(let error):
                failures.append(CELShadowCompileFailure(
                    ruleID: rule.id,
                    rulePath: rule.protectedPathPrefix,
                    stage: CELShadowCompileStage(compileError: error),
                    errorText: String(describing: error)
                ))
            }
        }
        return CELShadowCompiledRules(rules: rules, policy: CELPolicy(rules: celRules), failures: failures)
    }

    // MARK: - Mismatch record

    private func recordMismatch(
        _ comparison: CELShadowComparison,
        submission: CELShadowSubmission,
        subject: PolicySubject,
        compiledRules: CELShadowCompiledRules
    ) {
        guard let ruleID = comparison.ruleID,
              let rule = submission.rules.first(where: { $0.id == ruleID }) else { return }
        let event = submission.event
        let sources = celSources(of: rule, in: compiledRules)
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

    // A rule that failed compilation has no CEL rule, so the record shows the
    // translator output that failed.
    private func celSources(of rule: FAARule, in compiledRules: CELShadowCompiledRules) -> CELShadowRuleSources {
        guard let celRule = compiledRules.policy.rules.first(where: { $0.id == rule.id }) else {
            let translation = FAARuleTranslator.translate(rule)
            return CELShadowRuleSources(appliesCondition: translation.appliesCondition, evaluation: translation.evaluation)
        }
        return CELShadowRuleSources(appliesCondition: celRule.appliesCondition?.source, evaluation: celRule.evaluation.source)
    }
}

// MARK: - Supporting types

private struct CELShadowCompiledRules {
    let rules: [FAARule]
    let policy: CELPolicy
    let failures: [CELShadowCompileFailure]
}

private struct CELShadowRuleSources {
    let appliesCondition: String?
    let evaluation: String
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
        switch celDecision {
        case .noRuleApplies:
            celDecisionKind = .noRuleApplies
            celRuleID = nil
            celErrorText = nil
        case .decided(let decision, let ruleID):
            celDecisionKind = CELShadowDecisionKind(decision)
            celRuleID = ruleID
            celErrorText = nil
        case .failed(let error, let ruleID):
            celDecisionKind = .error
            celRuleID = ruleID
            celErrorText = String(describing: error)
        }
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
    // from the CEL front end: the cost model or the lexer, parser and type checker.
    init(compileError: CELError) {
        switch compileError {
        case .costLimitExceeded:
            self = .costLimit
        case .sourceTooLong, .unexpectedCharacter, .unterminatedString, .invalidEscape, .integerOverflow,
             .unexpectedToken, .nestingTooDeep, .expressionTooTall, .unknownIdentifier, .unknownField,
             .unknownFunction, .typeMismatch, .unsupportedFeature, .evaluationFailed, .wrongResultType:
            self = .typeCheck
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
