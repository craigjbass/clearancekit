//
//  MCPRuleChange.swift
//  clearancekit
//

import Foundation

func ruleForMCPAdd(
    id: UUID,
    protectedPathPrefix: String,
    allowedSignatures: [ProcessSignature],
    enforceOnWriteOnly: Bool,
    doubleStarParentMatching: DoubleStarParentMatching,
    responsibleProcessChecks: [ProcessSignature]?
) -> FAARule {
    FAARule(
        id: id,
        protectedPathPrefix: protectedPathPrefix,
        source: .user,
        allowedSignatures: allowedSignatures,
        enforceOnWriteOnly: enforceOnWriteOnly,
        doubleStarParentMatching: doubleStarParentMatching,
        responsibleProcessChecks: responsibleProcessChecks ?? defaultResponsibleProcessChecks
    )
}

func ruleForMCPUpdate(
    existing: FAARule,
    allowedSignatures: [ProcessSignature],
    enforceOnWriteOnly: Bool,
    doubleStarParentMatching: DoubleStarParentMatching,
    responsibleProcessChecks: [ProcessSignature]?
) -> FAARule {
    FAARule(
        id: existing.id,
        protectedPathPrefix: existing.protectedPathPrefix,
        source: existing.source,
        allowedProcessPaths: existing.allowedProcessPaths,
        allowedSignatures: allowedSignatures,
        allowedAncestorProcessPaths: existing.allowedAncestorProcessPaths,
        allowedAncestorSignatures: existing.allowedAncestorSignatures,
        enforceOnWriteOnly: enforceOnWriteOnly,
        requireValidSigning: existing.requireValidSigning,
        authorizedSignatures: existing.authorizedSignatures,
        requiresAuthorization: existing.requiresAuthorization,
        authorizationSessionDuration: existing.authorizationSessionDuration,
        doubleStarParentMatching: doubleStarParentMatching,
        responsibleProcessChecks: responsibleProcessChecks ?? existing.responsibleProcessChecks
    )
}

func requireNoWildcardResponsibleProcessChecks(_ checks: [ProcessSignature]?) throws {
    guard let wildcardEntry = checks?.first(where: \.containsWildcard) else { return }
    throw MCPToolFailure.wildcardResponsibleProcessCheck(wildcardEntry)
}
