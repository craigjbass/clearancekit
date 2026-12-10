//
//  TranslatedRuleDisplay.swift
//  clearancekit
//

import Foundation

/// The read-only CEL form of an `FAARule` for "View as JSON". Existing rules
/// have no title, so the path pattern is the title.
enum TranslatedRuleDisplay {
    private static let legacyDoubleStarNote = "Moves of directories below `**` are not checked (legacy rule)."

    static func definition(for rule: FAARule) -> CELRuleDefinition {
        FAARuleTranslator.definition(for: rule)
    }

    static func legacyNote(for rule: FAARule) -> String? {
        rule.usesDoubleStarCompatibilityMode ? legacyDoubleStarNote : nil
    }
}
