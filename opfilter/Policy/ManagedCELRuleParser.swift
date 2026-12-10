//
//  ManagedCELRuleParser.swift
//  opfilter
//
//  Parses a plist dictionary entry from the MDM-delivered CELRules array into
//  a CELRuleDefinition. The parser reads typed plist values only and does not
//  compile CEL or check AppliesPath; the policy builder reports a compile
//  failure, so an invalid AppliesPath is listed as not enforced.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

private enum ManagedCELRuleKey {
    static let id = "ID"
    static let title = "Title"
    static let description = "Description"
    static let mitre = "MITRE"
    static let appliesPath = "AppliesPath"
    static let appliesWhen = "AppliesWhen"
    static let evaluate = "Evaluate"
    static let authorizationSessionSeconds = "AuthorizationSessionSeconds"
    static let doubleStarParentMatching = "DoubleStarParentMatching"
}

func parseManagedCELRule(_ dict: [String: Any]) -> CELRuleDefinition? {
    guard let title = dict[ManagedCELRuleKey.title] as? String, !title.isEmpty else {
        logger.warning("ManagedCELRuleLoader: Skipping rule with missing or empty Title")
        return nil
    }
    guard let appliesPath = dict[ManagedCELRuleKey.appliesPath] as? String else {
        logger.warning("ManagedCELRuleLoader: Skipping rule \(title, privacy: .public) with missing AppliesPath")
        return nil
    }
    guard let evaluation = dict[ManagedCELRuleKey.evaluate] as? String else {
        logger.warning("ManagedCELRuleLoader: Skipping rule \(title, privacy: .public) with missing Evaluate")
        return nil
    }

    let appliesWhenValue = dict[ManagedCELRuleKey.appliesWhen]
    let definition = CELRuleDefinition(
        id: parseRuleID(dict[ManagedCELRuleKey.id], appliesPath: appliesPath, title: title),
        title: title,
        ruleDescription: dict[ManagedCELRuleKey.description] as? String ?? "",
        mitreTechniqueIDs: parseMITRETechniqueIDs(dict[ManagedCELRuleKey.mitre], title: title),
        appliesPath: appliesPath,
        appliesCondition: appliesWhenValue as? String,
        evaluation: evaluation,
        authorizationSessionDuration: parseSessionDuration(dict[ManagedCELRuleKey.authorizationSessionSeconds], title: title),
        doubleStarParentMatching: parseDoubleStarParentMatching(dict[ManagedCELRuleKey.doubleStarParentMatching], title: title),
        tests: []
    )
    guard appliesWhenValue == nil || appliesWhenValue is String else {
        logger.error("ManagedCELRuleLoader: AppliesWhen for rule \(title, privacy: .public) is not a string — the rule denies all access to its AppliesPath")
        return definition.withAppliesConditionIssue(.notText)
    }
    return definition
}

private func parseRuleID(_ value: Any?, appliesPath: String, title: String) -> UUID {
    if let idString = value as? String, let parsed = UUID(uuidString: idString) {
        return parsed
    }
    return uuidV5(namespace: uuidV5URLNamespace, name: "\(appliesPath)\n\(title)")
}

private func parseMITRETechniqueIDs(_ value: Any?, title: String) -> [MITRETechniqueID] {
    guard let entries = value as? [String] else { return [] }
    return entries.compactMap { entry in
        guard let identifier = MITRETechniqueID(entry) else {
            logger.warning("ManagedCELRuleLoader: Dropping invalid MITRE ID \(entry, privacy: .public) for rule \(title, privacy: .public)")
            return nil
        }
        return identifier
    }
}

// An unknown value gives the stricter matching, so a typo in a profile never
// opens the parent-directory bypass.
private func parseDoubleStarParentMatching(_ value: Any?, title: String) -> DoubleStarParentMatching {
    guard let value else { return .allNestedDirectories }
    guard let name = value as? String, let matching = DoubleStarParentMatching(rawValue: name) else {
        logger.error("ManagedCELRuleLoader: DoubleStarParentMatching for rule \(title, privacy: .public) is not all_nested_directories or stop_at_double_star — using all_nested_directories")
        return .allNestedDirectories
    }
    return matching
}

// A non-finite value would trap when opfilter encodes the definition to JSON.
private func parseSessionDuration(_ value: Any?, title: String) -> TimeInterval {
    let fallback = CELRuleDefinition.defaultAuthorizationSessionDuration
    guard let value else { return fallback }
    guard let seconds = (value as? NSNumber)?.doubleValue, seconds.isFinite, seconds > 0 else {
        logger.warning("ManagedCELRuleLoader: AuthorizationSessionSeconds for rule \(title, privacy: .public) is not a finite number above zero — using the default")
        return fallback
    }
    return seconds
}
