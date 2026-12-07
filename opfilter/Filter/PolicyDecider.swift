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
    let subject: PolicySubject
}

extension PolicyQuery {
    init(event: FileAuthEvent, subject: PolicySubject) {
        self.init(
            path: event.path,
            secondaryPath: event.secondaryPath,
            reach: event.reach,
            accessKind: event.accessKind,
            operation: event.operation.rawValue,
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
    ) -> PolicyDecision {
        let process = query.subject.process
        if isGloballyAllowed(allowlist: allowlist, processPath: process.processPath, signingID: process.signingID, teamID: process.teamID) {
            return .globallyAllowed
        }
        if !ancestorAllowlist.isEmpty, isGloballyAllowedByAncestry(ancestorAllowlist: ancestorAllowlist, ancestors: query.subject.ancestors) {
            return .globallyAllowed
        }
        switch policy {
        case .currentEngine(let rules):
            return checkFAAPolicy(
                rules: rules,
                path: query.path,
                secondaryPath: query.secondaryPath,
                reach: query.reach,
                subject: query.subject,
                accessKind: query.accessKind
            )
        case .cel(let deciding):
            return CELPolicyDecisionMapping.policyDecision(deciding.policy.decide(CELEventBinding.request(for: query)))
        }
    }
}
