import Foundation

enum CELPolicyDecisionMapping {
    static func policyDecision(_ decision: CELPolicyDecision) -> PolicyDecision {
        switch decision {
        case .noRuleApplies:
            return .noRuleApplies
        case .decided(let verdict):
            return policyDecision(verdict)
        case .failed(_, let rule):
            return denied(by: rule, criteria: CELCriterionText.evaluationFailed(rule), checkedProcess: .itself)
        }
    }

    private static func policyDecision(_ verdict: CELRuleVerdict) -> PolicyDecision {
        let rule = verdict.rule
        let criterion = CELCriterionText.matched(rule)
        switch verdict.decision {
        case .allow:
            return .allowed(
                ruleID: rule.id,
                ruleName: rule.appliesPath,
                ruleSource: rule.source,
                matchedCriterion: criterion,
                checkedProcess: checkedProcess(verdict.checkedProcess)
            )
        case .deny:
            return denied(by: rule, criteria: criterion, checkedProcess: checkedProcess(verdict.checkedProcess))
        case .requireAuthorization:
            return authorizationDecision(verdict, criterion: criterion)
        }
    }

    // Touch ID needs a known process to name in the prompt, so an unknown
    // responsible process cannot be authorized and is denied, as in checkFAAPolicy.
    private static func authorizationDecision(_ verdict: CELRuleVerdict, criterion: String) -> PolicyDecision {
        let rule = verdict.rule
        let identifiedProcess: IdentifiedProcess
        switch verdict.checkedProcess {
        case .itself:
            identifiedProcess = .itself
        case .responsible(let facts):
            identifiedProcess = .responsible(processFacts(facts))
        case .unknownResponsible:
            return denied(by: rule, criteria: CELCriterionText.knownResponsibleRequired(rule), checkedProcess: .unknownResponsible)
        }
        return .requiresAuthorization(
            ruleID: rule.id,
            ruleName: rule.appliesPath,
            ruleSource: rule.source,
            criterion: criterion,
            sessionDuration: verdict.sessionDuration,
            checkedProcess: identifiedProcess,
            additionalSessions: verdict.additionalSessions
        )
    }

    private static func denied(by rule: CELRuleIdentity, criteria: String, checkedProcess: CheckedProcess) -> PolicyDecision {
        .denied(
            ruleID: rule.id,
            ruleName: rule.appliesPath,
            ruleSource: rule.source,
            allowedCriteria: criteria,
            checkedProcess: checkedProcess
        )
    }

    private static func checkedProcess(_ checkedProcess: CELCheckedProcess) -> CheckedProcess {
        switch checkedProcess {
        case .itself: return .itself
        case .responsible(let facts): return .responsible(processFacts(facts))
        case .unknownResponsible: return .unknownResponsible
        }
    }

    private static func processFacts(_ facts: CELProcessFacts) -> ProcessFacts {
        ProcessFacts(processPath: facts.path, teamID: facts.teamID, signingID: facts.signingID)
    }
}

private enum CELCriterionText {
    static func matched(_ rule: CELRuleIdentity) -> String {
        "CEL: \(rule.title)"
    }

    static func knownResponsibleRequired(_ rule: CELRuleIdentity) -> String {
        "\(matched(rule)): known responsible process required"
    }

    static func evaluationFailed(_ rule: CELRuleIdentity) -> String {
        "\(matched(rule)): evaluation failed"
    }
}
