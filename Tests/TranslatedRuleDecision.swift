//
//  TranslatedRuleDecision.swift
//  clearancekitTests
//
//  The tests in this target that build FAARules decide with the CEL policy
//  over the FAARuleTranslator form of those rules. CEL is the only engine
//  (#207), and FAARule stays as the MDM, form and preset input.
//

import Foundation

enum TranslatedRulePolicy {
    private static let operation = "open"

    // Each rule keeps its source. The deciding policy orders the sources as
    // built-in, managed, then user, and keeps the order inside one source.
    static func deciding(_ rules: [FAARule]) -> CELDecidingPolicy {
        CELDecidingPolicy(CELPolicySources(
            builtinRules: definitions(of: rules, source: .builtin),
            managedRules: definitions(of: rules, source: .mdm),
            userRules: definitions(of: rules, source: .user)
        ))
    }

    static func enforced(_ rules: [FAARule]) -> EnforcedPolicy {
        EnforcedPolicy(deciding(rules))
    }

    static func decide(
        rules: [FAARule],
        allowlist: [AllowlistEntry],
        ancestorAllowlist: [AncestorAllowlistEntry],
        path: String,
        secondaryPath: String?,
        reach: OperationReach,
        subject: PolicySubject,
        accessKind: AccessKind
    ) -> PolicyDecision {
        let query = PolicyQuery(
            path: path,
            secondaryPath: secondaryPath,
            reach: reach,
            accessKind: accessKind,
            operation: operation,
            allowCacheScope: .notCached,
            subject: subject
        )
        return PolicyDecider.decide(query, policy: enforced(rules), allowlist: allowlist, ancestorAllowlist: ancestorAllowlist).decision
    }

    private static func definitions(of rules: [FAARule], source: RuleSource) -> [CELRuleDefinition] {
        rules.filter { $0.source == source }.map(FAARuleTranslator.definition(for:))
    }
}

func decideTranslatedRules(
    rules: [FAARule],
    allowlist: [AllowlistEntry],
    ancestorAllowlist: [AncestorAllowlistEntry] = [],
    path: String,
    secondaryPath: String? = nil,
    reach: OperationReach,
    subject: PolicySubject,
    accessKind: AccessKind
) -> PolicyDecision {
    TranslatedRulePolicy.decide(
        rules: rules,
        allowlist: allowlist,
        ancestorAllowlist: ancestorAllowlist,
        path: path,
        secondaryPath: secondaryPath,
        reach: reach,
        subject: subject,
        accessKind: accessKind
    )
}

func decideTranslatedRules(
    rules: [FAARule],
    allowlist: [AllowlistEntry],
    ancestorAllowlist: [AncestorAllowlistEntry] = [],
    path: String,
    process: ProcessFacts,
    responsibleProcess: ResponsibleProcess,
    accessKind: AccessKind,
    ancestryProvider: @Sendable () async -> [AncestorInfo],
    responsibleAncestryProvider: @Sendable () async -> [AncestorInfo]
) async -> PolicyDecision {
    let subject = PolicySubject(
        process: process,
        ancestors: await ancestryProvider(),
        responsibleProcess: responsibleProcess,
        responsibleAncestors: await responsibleAncestryProvider()
    )
    return decideTranslatedRules(rules: rules, allowlist: allowlist, ancestorAllowlist: ancestorAllowlist, path: path, reach: .singlePath, subject: subject, accessKind: accessKind)
}

func decideTranslatedRules(
    rules: [FAARule],
    path: String,
    secondaryPath: String? = nil,
    reach: OperationReach = .singlePath,
    subject: PolicySubject,
    accessKind: AccessKind
) -> PolicyDecision {
    decideTranslatedRules(rules: rules, allowlist: [], path: path, secondaryPath: secondaryPath, reach: reach, subject: subject, accessKind: accessKind)
}

func decideTranslatedRules(
    rules: [FAARule],
    path: String,
    process: ProcessFacts,
    responsibleProcess: ResponsibleProcess,
    accessKind: AccessKind,
    ancestryProvider: @Sendable () async -> [AncestorInfo],
    responsibleAncestryProvider: @Sendable () async -> [AncestorInfo]
) async -> PolicyDecision {
    await decideTranslatedRules(
        rules: rules,
        allowlist: [],
        path: path,
        process: process,
        responsibleProcess: responsibleProcess,
        accessKind: accessKind,
        ancestryProvider: ancestryProvider,
        responsibleAncestryProvider: responsibleAncestryProvider
    )
}
