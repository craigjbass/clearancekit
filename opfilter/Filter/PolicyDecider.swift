//
//  PolicyDecider.swift
//  opfilter
//

struct PolicyQuery {
    let path: String
    let secondaryPath: String?
    let reach: OperationReach
    let accessKind: AccessKind
    let operation: String
    let allowCacheScope: CELAllowCacheScope
    let subject: PolicySubject
}

struct PolicyOutcome {
    let decision: PolicyDecision
    let ruleAllowCacheability: CELDecisionCacheability
}

extension PolicyQuery {
    init(event: FileAuthEvent, subject: PolicySubject, allowCacheScope: CELAllowCacheScope) {
        self.init(
            path: event.path,
            secondaryPath: event.secondaryPath,
            reach: event.reach,
            accessKind: event.accessKind,
            operation: event.operation.rawValue,
            allowCacheScope: allowCacheScope,
            subject: subject
        )
    }
}

enum PolicyDecider {
    // The global allowlist and the ancestor allowlist apply before either
    // engine, the same as evaluateAccess.
    static func decide(
        _ query: PolicyQuery,
        policy: EnforcedPolicy,
        allowlist: [AllowlistEntry],
        ancestorAllowlist: [AncestorAllowlistEntry]
    ) -> PolicyOutcome {
        let process = query.subject.process
        if isGloballyAllowed(allowlist: allowlist, processPath: process.processPath, signingID: process.signingID, teamID: process.teamID) {
            return PolicyOutcome(decision: .globallyAllowed, ruleAllowCacheability: .notCacheable)
        }
        if !ancestorAllowlist.isEmpty, isGloballyAllowedByAncestry(ancestorAllowlist: ancestorAllowlist, ancestors: query.subject.ancestors) {
            return PolicyOutcome(decision: .globallyAllowed, ruleAllowCacheability: .notCacheable)
        }
        switch policy {
        case .currentEngine(let rules):
            let decision = checkFAAPolicy(
                rules: rules,
                path: query.path,
                secondaryPath: query.secondaryPath,
                reach: query.reach,
                subject: query.subject,
                accessKind: query.accessKind
            )
            return PolicyOutcome(decision: decision, ruleAllowCacheability: .notCacheable)
        case .cel(let deciding, _):
            let cacheableDecision = deciding.policy.decide(CELEventBinding.request(for: query), cacheScope: query.allowCacheScope)
            return PolicyOutcome(
                decision: CELPolicyDecisionMapping.policyDecision(cacheableDecision.decision),
                ruleAllowCacheability: cacheableDecision.cacheability
            )
        }
    }
}
