//
//  SuspectRuleLockdown.swift
//  opfilter
//
//  Builds the rules that opfilter enforces for user rules whose signature
//  failed verification.
//

import Foundation

extension FAARule {
    /// The protected path stays enforced, but every allow criterion is dropped,
    /// because a tampered table can widen who is allowed.
    var lockedDown: FAARule {
        FAARule(
            id: id,
            protectedPathPrefix: protectedPathPrefix,
            source: .user,
            requireValidSigning: true
        )
    }
}

extension CELRuleDefinition {
    private static let denyEveryAccess = "DENY"

    /// The applies path stays enforced, but the rule denies every access on
    /// it, because a tampered table can widen who is allowed. A rule whose
    /// applies path is not valid fails to compile and is not enforced.
    var lockedDown: CELRuleDefinition {
        CELRuleDefinition(
            id: id,
            title: title,
            ruleDescription: ruleDescription,
            mitreTechniqueIDs: mitreTechniqueIDs,
            appliesPath: appliesPath,
            appliesCondition: nil,
            evaluation: Self.denyEveryAccess,
            authorizationSessionDuration: authorizationSessionDuration,
            doubleStarParentMatching: doubleStarParentMatching,
            tests: tests
        )
    }
}

extension JailRule {
    /// The jail stays applied, but its allowed paths are dropped, because a
    /// tampered table can widen where the jailed process may go.
    var lockedDown: JailRule {
        JailRule(
            id: id,
            name: name,
            source: .user,
            jailedSignature: jailedSignature,
            allowedPathPrefixes: []
        )
    }
}
