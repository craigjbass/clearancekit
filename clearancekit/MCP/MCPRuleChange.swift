//
//  MCPRuleChange.swift
//  clearancekit
//
//  Builds the rule that an MCP add_rule, update_rule or remove_rule call asks for.
//
//  MCP-only constraints, where MCP behaviour differs from the GUI
//  (each one is tested in MCPOnlyConstraintsTests):
//  - A risky rule needs acknowledge_allow_risk: true instead of the allow-risk dialog.
//  - A wildcard responsible_process_checks entry is refused.
//  - update_rule and remove_rule change only user rules.
//  - An empty team ID in a signature becomes the Apple team ID.
//  - update_rule replaces the whole allowed_signatures list, so the list is required.
//  - Touch ID is asked for at `initialize` (MCPSessionStore), not only per change.
//

import Foundation

func mcpRuleToAdd(_ arguments: MCPArguments) throws -> FAARule {
    let responsibleProcessChecks = try arguments.optionalSignatures(.responsibleProcessChecks)
    try requireNoWildcardResponsibleProcessChecks(responsibleProcessChecks)
    let rule = ruleForMCPAdd(
        id: try arguments.optionalUUID(.id) ?? UUID(),
        protectedPathPrefix: try arguments.requiredNonEmptyString(.protectedPathPrefix),
        allowedSignatures: try arguments.optionalSignatures(.allowedSignatures) ?? [],
        enforceOnWriteOnly: try arguments.optionalBool(.enforceOnWriteOnly) ?? false,
        doubleStarParentMatching: try arguments.optionalDoubleStarParentMatching() ?? .allNestedDirectories,
        responsibleProcessChecks: responsibleProcessChecks
    )
    try requireAllowRiskAcknowledgement(for: rule, acknowledgement: try arguments.allowRiskAcknowledgement())
    return rule
}

func mcpRuleToUpdate(_ arguments: MCPArguments, userRules: [FAARule]) throws -> FAARule {
    let existing = try userRule(identifiedBy: arguments, in: userRules)
    let responsibleProcessChecks = try arguments.optionalSignatures(.responsibleProcessChecks)
    try requireNoWildcardResponsibleProcessChecks(responsibleProcessChecks)
    let updated = ruleForMCPUpdate(
        existing: existing,
        allowedSignatures: try arguments.requiredSignatures(.allowedSignatures),
        enforceOnWriteOnly: try arguments.optionalBool(.enforceOnWriteOnly) ?? existing.enforceOnWriteOnly,
        doubleStarParentMatching: try arguments.optionalDoubleStarParentMatching() ?? existing.doubleStarParentMatching,
        responsibleProcessChecks: responsibleProcessChecks
    )
    try requireAllowRiskAcknowledgement(for: updated, acknowledgement: try arguments.allowRiskAcknowledgement())
    return updated
}

func mcpRuleToRemove(_ arguments: MCPArguments, userRules: [FAARule]) throws -> FAARule {
    try userRule(identifiedBy: arguments, in: userRules)
}

private func userRule(identifiedBy arguments: MCPArguments, in userRules: [FAARule]) throws -> FAARule {
    let id = try arguments.requiredUUID(.id)
    guard let rule = userRules.first(where: { $0.id == id }) else {
        throw MCPToolFailure.userRuleNotFound(id)
    }
    return rule
}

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
