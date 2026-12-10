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

enum PresetCopyState: Equatable {
    case notPresetCopy
    case matchesPreset
    case outOfDateOrEdited

    static let outOfDateOrEditedLabel = "Out of date or edited"

    var label: String? {
        switch self {
        case .notPresetCopy, .matchesPreset: return nil
        case .outOfDateOrEdited: return Self.outOfDateOrEditedLabel
        }
    }
}

struct CELRuleListEntry: Identifiable, Equatable {
    let definition: CELRuleDefinition
    let source: RuleSource
    let badge: CELRuleEnforcementBadge
    let compileErrorText: String?
    let presetCopyState: PresetCopyState

    var id: String { "\(source.rawValue)-\(definition.id.uuidString)" }
}

struct CELRuleListContent: Equatable {
    let entries: [CELRuleListEntry]
    let otherCompileFailures: [CELRuleCompileFailure]

    init(
        builtinRules: [CELRuleDefinition],
        userRules: [CELRuleDefinition],
        managedRules: [CELRuleDefinition],
        compileFailures: [CELRuleCompileFailure],
        engineMode: CELEngineMode,
        presetRules: [CELRuleDefinition]
    ) {
        let listedRules = builtinRules.map { (definition: $0, source: RuleSource.builtin) }
            + managedRules.map { (definition: $0, source: RuleSource.mdm) }
            + userRules.map { (definition: $0, source: RuleSource.user) }
        entries = listedRules.map { rule in
            let failure = compileFailures.first { $0.ruleID == rule.definition.id && $0.source == rule.source }
            return CELRuleListEntry(
                definition: rule.definition,
                source: rule.source,
                badge: Self.badge(for: failure, engineMode: engineMode),
                compileErrorText: failure?.errorText,
                presetCopyState: Self.presetCopyState(of: rule.definition, source: rule.source, presetRules: presetRules)
            )
        }
        otherCompileFailures = compileFailures.filter { failure in
            !listedRules.contains { $0.definition.id == failure.ruleID && $0.source == failure.source }
        }
    }

    // Only a user rule is a copy of a preset: turning a preset on saves its
    // rules as user rules with the preset rule IDs.
    private static func presetCopyState(of definition: CELRuleDefinition, source: RuleSource, presetRules: [CELRuleDefinition]) -> PresetCopyState {
        guard source == .user, let shipped = presetRules.first(where: { $0.id == definition.id }) else { return .notPresetCopy }
        return shipped == definition ? .matchesPreset : .outOfDateOrEdited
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
