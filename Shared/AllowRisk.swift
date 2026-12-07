//
//  AllowRisk.swift
//  clearancekit
//

import Foundation

public enum AllowRisk: Hashable {
    case noKnownRisk
    case spotlightIndexer
    case webKitService
    case responsibleProcessAllow
    case broadResponsibleProcessCheck
    case signingIDFromAnyTeam
    case tooManyIdentitiesToCheck
}

public extension AllowRisk {
    var subject: String {
        switch self {
        case .noKnownRisk: return "no known risk"
        case .spotlightIndexer: return "a Spotlight indexer"
        case .webKitService: return "a WebKit service"
        case .responsibleProcessAllow: return "an app that is the responsible process for WebKit services"
        case .broadResponsibleProcessCheck: return "the processes that an app starts, through a responsible process check outside Apple's WebKit services"
        case .signingIDFromAnyTeam: return "any program that uses this signing ID, including a program that a local user signs ad hoc"
        case .tooManyIdentitiesToCheck: return "too many process identities for the risk check to test"
        }
    }
}

public func allowRisk(for signature: ProcessSignature) -> AllowRisk {
    let indexerRisk = riskWhenAnyIndexerMatches { signature.matches(resolvedTeamID: appleTeamID, signingID: $0) }
    guard indexerRisk == .noKnownRisk else { return indexerRisk }
    if signatureMatchesWebKitService(signature) { return .webKitService }
    return signature.matchesSigningIDFromAnyTeam ? .signingIDFromAnyTeam : .noKnownRisk
}

public func allowRisk(for entry: AllowlistEntry) -> AllowRisk {
    riskOfMatchCriteria(entry.matchCriteria)
}

public func allowRisk(for entry: AncestorAllowlistEntry) -> AllowRisk {
    riskOfMatchCriteria(entry.matchCriteria)
}

public func allowRisk(for rule: FAARule) -> AllowRisk {
    let signatures = rule.allowedSignatures + rule.allowedAncestorSignatures + rule.authorizedSignatures
    let allowsIndexerSignature = signatures.contains { allowRisk(for: $0) == .spotlightIndexer }
    let allowsIndexerPath = (rule.allowedProcessPaths + rule.allowedAncestorProcessPaths).contains(where: isSpotlightIndexerPath)
    if allowsIndexerSignature || allowsIndexerPath { return .spotlightIndexer }
    let allowsUncheckedWebKitService = defaultResponsibleProcessChecks.contains { webKitService in
        guard !rule.responsibleProcessChecks.contains(where: { $0.matches(resolvedTeamID: webKitService.teamID, signingID: webKitService.signingID) }) else { return false }
        let allowedBySignature = signatures.contains { $0.matches(resolvedTeamID: webKitService.teamID, signingID: webKitService.signingID) }
        let allowedByPath = (rule.allowedProcessPaths + rule.allowedAncestorProcessPaths).contains { isWebKitServicePath($0, of: webKitService) }
        return allowedBySignature || allowedByPath
    }
    if allowsUncheckedWebKitService { return .webKitService }
    if rule.responsibleProcessChecks.contains(where: isBroadResponsibleProcessCheck) { return .broadResponsibleProcessCheck }
    return rule.signaturesThatAcceptAnySigner.contains(where: \.matchesSigningIDFromAnyTeam) ? .signingIDFromAnyTeam : .noKnownRisk
}

private extension FAARule {
    // requireValidSigning denies the process itself when it has no team ID.
    // It does not check ancestors, so ancestor signatures stay in the list.
    var signaturesThatAcceptAnySigner: [ProcessSignature] {
        switch requireValidSigning {
        case true: return allowedAncestorSignatures
        case false: return allowedSignatures + allowedAncestorSignatures + authorizedSignatures
        }
    }
}

private extension ProcessSignature {
    var matchesSigningIDFromAnyTeam: Bool {
        teamID == "*" && signingID != "*"
    }
}

private extension ProcessMatchCriteria {
    var matchesSigningIDFromAnyTeam: Bool {
        !platformBinary && teamID.isEmpty && !signingID.isEmpty && signingID != "*"
    }
}

private func isBroadResponsibleProcessCheck(_ check: ProcessSignature) -> Bool {
    check.containsWildcard || !defaultResponsibleProcessChecks.contains(check)
}

private func signatureMatchesWebKitService(_ signature: ProcessSignature) -> Bool {
    defaultResponsibleProcessChecks.contains { signature.matches(resolvedTeamID: $0.teamID, signingID: $0.signingID) }
}

private func isWebKitServicePath(_ processPath: String, of webKitService: ProcessSignature) -> Bool {
    guard !processPath.isEmpty else { return false }
    return URL(fileURLWithPath: processPath).lastPathComponent == webKitService.signingID
}

private func isSpotlightIndexerPath(_ processPath: String) -> Bool {
    guard !processPath.isEmpty else { return false }
    return spotlightIndexerBinaryNames.contains(URL(fileURLWithPath: processPath).lastPathComponent)
}

private func riskOfMatchCriteria(_ criteria: ProcessMatchCriteria) -> AllowRisk {
    if isSpotlightIndexerPath(criteria.processPath) { return .spotlightIndexer }
    let indexerRisk = riskWhenAnyIndexerMatches { criteria.matches(processPath: "", signingID: $0, teamID: appleTeamID) }
    guard indexerRisk == .noKnownRisk else { return indexerRisk }
    let allowsWebKitService = defaultResponsibleProcessChecks.contains {
        isWebKitServicePath(criteria.processPath, of: $0)
            || criteria.matches(processPath: "", signingID: $0.signingID, teamID: $0.teamID)
    }
    if allowsWebKitService { return .webKitService }
    return criteria.matchesSigningIDFromAnyTeam ? .signingIDFromAnyTeam : .noKnownRisk
}

private func riskWhenAnyIndexerMatches(_ matchesIndexer: (String) -> Bool) -> AllowRisk {
    spotlightIndexerSigningIDs.contains(where: matchesIndexer) ? .spotlightIndexer : .noKnownRisk
}
