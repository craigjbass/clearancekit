import Foundation

struct CELPolicyRequest {
    let path: String
    let secondaryPath: String?
    let reach: OperationReach
    let access: CELAccessKind
    let operation: String
    let process: CELProcessFacts
    let responsible: CELProcessFacts?
    let processAncestors: () -> [CELProcessFacts]
    let responsibleAncestors: () -> [CELProcessFacts]
}

struct CELPolicy: Sendable {
    let rules: [CELRule]

    func decide(_ request: CELPolicyRequest) -> CELPolicyDecision {
        let contexts = CELPolicyContexts(request)
        let primaryDecision = decide(path: request.path, reach: request.reach, contexts: contexts)
        guard let secondaryPath = request.secondaryPath else { return primaryDecision }
        let secondaryDecision = decide(path: secondaryPath, reach: request.reach, contexts: contexts)
        return primaryDecision.moreRestrictive(than: secondaryDecision)
    }

    private func decide(path: String, reach: OperationReach, contexts: CELPolicyContexts) -> CELPolicyDecision {
        let pathDecision = firstDecision(protecting: path, in: contexts.context(path: path, access: contexts.requestedAccess))
        switch reach {
        case .singlePath:
            return pathDecision
        case .subtree:
            let rulesBeneathDecision = decisionOfRules(beneath: path, in: contexts.context(path: path, access: .write))
            return pathDecision.moreRestrictive(than: rulesBeneathDecision)
        }
    }

    private func firstDecision(protecting path: String, in context: CELEvaluationContext) -> CELPolicyDecision {
        for rule in rulesProtecting(path) {
            guard case .reached(let decision) = outcome(of: rule, in: context) else { continue }
            return decision
        }
        return .noRuleApplies
    }

    private func rulesProtecting(_ path: String) -> [CELRule] {
        let matching = rules.enumerated().filter { _, rule in pathIsProtected(path, by: rule.appliesPath) }
        let sorted = matching.sorted { lhs, rhs in
            if lhs.element.specificity != rhs.element.specificity { return lhs.element.specificity > rhs.element.specificity }
            if lhs.element.hasAppliesCondition != rhs.element.hasAppliesCondition { return lhs.element.hasAppliesCondition }
            return lhs.offset < rhs.offset
        }
        return sorted.map(\.element)
    }

    // Moving or copying a directory moves or copies everything inside it, so the
    // operation is a write to every protected path beneath, as in checkRulesBeneath.
    private func decisionOfRules(beneath path: String, in writeContext: CELEvaluationContext) -> CELPolicyDecision {
        let decisions = rules
            .filter { pathContainsProtectedPaths(path, by: $0.appliesPath, matching: $0.doubleStarParentMatching) }
            .compactMap { rule -> CELPolicyDecision? in
                guard case .reached(let decision) = outcome(of: rule, in: writeContext) else { return nil }
                return decision
            }
        guard let firstDecision = decisions.first else { return .noRuleApplies }
        return decisions.dropFirst().reduce(firstDecision) { $0.moreRestrictive(than: $1) }
    }

    private func outcome(of rule: CELRule, in context: CELEvaluationContext) -> CELRuleOutcome {
        context.startRuleEvaluation()
        switch appliesConditionState(of: rule, in: context) {
        case .holds:
            return .reached(evaluationDecision(of: rule, in: context))
        case .doesNotHold:
            return .skipped
        case .failed(let error):
            return .reached(.failed(error, rule: rule.identity))
        }
    }

    private func appliesConditionState(of rule: CELRule, in context: CELEvaluationContext) -> CELAppliesConditionState {
        guard let appliesCondition = rule.appliesCondition else { return .holds }
        switch appliesCondition.expression.evaluate(context) {
        case .success(.bool(true)):
            return .holds
        case .success(.bool(false)):
            return .doesNotHold
        case .success(let unexpected):
            return .failed(.evaluationFailed(CELPolicyFailure.appliesConditionNotBool(unexpected)))
        case .failure(let error):
            return .failed(error)
        }
    }

    private func evaluationDecision(of rule: CELRule, in context: CELEvaluationContext) -> CELPolicyDecision {
        switch rule.evaluation.expression.evaluate(context) {
        case .success(.decision(let decision)):
            return .decided(verdict(decision, of: rule, checkedProcess: context.checkedProcess))
        case .success(let unexpected):
            return .failed(.evaluationFailed(CELPolicyFailure.evaluationNotDecision(unexpected)), rule: rule.identity)
        case .failure(let error):
            return .failed(error, rule: rule.identity)
        }
    }

    private func verdict(_ decision: CELDecision, of rule: CELRule, checkedProcess: CELCheckedProcess) -> CELRuleVerdict {
        CELRuleVerdict(
            decision: enforcedDecision(decision, checkedProcess: checkedProcess),
            rule: rule.identity,
            checkedProcess: checkedProcess,
            sessionDuration: rule.authorizationSessionDuration,
            additionalSessions: []
        )
    }

    // Touch ID needs a known process to name in the prompt. checkFAAPolicy
    // denies when the responsible process is unknown, so REQUIRE_AUTHORIZATION
    // reached after responsible was found null is a deny.
    private func enforcedDecision(_ decision: CELDecision, checkedProcess: CELCheckedProcess) -> CELDecision {
        switch (decision, checkedProcess) {
        case (.requireAuthorization, .unknownResponsible): return .deny
        case (.allow, _), (.deny, _), (.requireAuthorization, .itself), (.requireAuthorization, .responsible): return decision
        }
    }
}

private enum CELRuleOutcome {
    case skipped
    case reached(CELPolicyDecision)
}

private enum CELAppliesConditionState {
    case holds
    case doesNotHold
    case failed(CELError)
}

private enum CELPolicyFailure {
    static func appliesConditionNotBool(_ value: CELValue) -> String {
        "applies condition returned \(value), not a bool"
    }

    static func evaluationNotDecision(_ value: CELValue) -> String {
        "evaluation returned \(value), not a decision"
    }
}

private final class CELMemoizedAncestry {
    private let read: () -> [CELProcessFacts]
    private var cached: [CELProcessFacts]?

    init(_ read: @escaping () -> [CELProcessFacts]) {
        self.read = read
    }

    func ancestry() -> [CELProcessFacts] {
        if let cached { return cached }
        let ancestry = read()
        cached = ancestry
        return ancestry
    }
}

// One decide call builds a context for each path and access kind. All of them
// share one ancestry cache, so each ancestry closure runs at most one time.
private struct CELPolicyContexts {
    let requestedAccess: CELAccessKind
    private let request: CELPolicyRequest
    private let processAncestry: CELMemoizedAncestry
    private let responsibleAncestry: CELMemoizedAncestry

    init(_ request: CELPolicyRequest) {
        self.request = request
        self.requestedAccess = request.access
        self.processAncestry = CELMemoizedAncestry(request.processAncestors)
        self.responsibleAncestry = CELMemoizedAncestry(request.responsibleAncestors)
    }

    func context(path: String, access: CELAccessKind) -> CELEvaluationContext {
        CELEvaluationContext(
            path: path,
            access: access,
            operation: request.operation,
            process: request.process,
            processAncestors: processAncestry.ancestry,
            responsible: request.responsible,
            responsibleAncestors: responsibleAncestry.ancestry
        )
    }
}
