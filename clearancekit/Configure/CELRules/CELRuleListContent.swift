//
//  CELRuleListContent.swift
//  clearancekit
//

import Foundation

enum CELEngineMode: Equatable {
    case celDecides
    case currentEngineDecides

    init(celEngineDecides: Bool) {
        self = celEngineDecides ? .celDecides : .currentEngineDecides
    }
}

enum CELRuleEnforcementBadge: Equatable {
    case enforced
    case deniesAllAccess
    case notEnforced

    var label: String {
        switch self {
        case .enforced: return "Enforced"
        case .deniesAllAccess: return "Denies all access"
        case .notEnforced: return "Not enforced"
        }
    }
}

struct CELRuleListEntry: Identifiable, Equatable {
    let definition: CELRuleDefinition
    let source: RuleSource
    let badge: CELRuleEnforcementBadge
    let compileErrorText: String?

    var id: UUID { definition.id }
}

/// The rows of the CEL rules list. Managed rules come first, the same order
/// opfilter uses. A compile failure that matches no listed CEL rule (for
/// example a translated `FAARule`) is kept in `otherCompileFailures`.
struct CELRuleListContent: Equatable {
    let entries: [CELRuleListEntry]
    let otherCompileFailures: [CELRuleCompileFailure]

    init(
        userRules: [CELRuleDefinition],
        managedRules: [CELRuleDefinition],
        compileFailures: [CELRuleCompileFailure],
        engineMode: CELEngineMode
    ) {
        let listedRules = managedRules.map { (definition: $0, source: RuleSource.mdm) }
            + userRules.map { (definition: $0, source: RuleSource.user) }
        entries = listedRules.map { rule in
            let failure = compileFailures.first { $0.ruleID == rule.definition.id && $0.source == rule.source }
            return CELRuleListEntry(
                definition: rule.definition,
                source: rule.source,
                badge: Self.badge(for: failure, engineMode: engineMode),
                compileErrorText: failure?.errorText
            )
        }
        otherCompileFailures = compileFailures.filter { failure in
            !listedRules.contains { $0.definition.id == failure.ruleID && $0.source == failure.source }
        }
    }

    private static func badge(for failure: CELRuleCompileFailure?, engineMode: CELEngineMode) -> CELRuleEnforcementBadge {
        switch engineMode {
        case .currentEngineDecides:
            return .notEnforced
        case .celDecides:
            guard let failure else { return .enforced }
            switch failure.enforcement {
            case .deniesAllAccess: return .deniesAllAccess
            case .notEnforced: return .notEnforced
            }
        }
    }
}
