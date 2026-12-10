//
//  TranslatedRuleDisplay.swift
//  clearancekit
//

import Foundation

/// The note that the read-only rule view shows for a rule in the `**`
/// compatibility mode.
enum TranslatedRuleDisplay {
    private static let legacyDoubleStarNote = "Moves of directories below `**` are not checked (legacy rule)."

    static func legacyNote(for definition: CELRuleDefinition) -> String? {
        definition.usesDoubleStarCompatibilityMode ? legacyDoubleStarNote : nil
    }
}
