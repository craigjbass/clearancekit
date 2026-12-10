//
//  AppProtectionEditSource.swift
//  clearancekit
//
//  Decides whether an app protection opens in the wizard or in the CEL editor.
//

import Foundation

enum AppProtectionEditSource: Equatable {
    case wizard([FAARule])
    case celEditor(CELRuleDefinition)
}

extension AppProtection {
    /// The drafts are an edit source only. When the user changed a stored rule
    /// in the CEL editor, the wizard cannot show that change, so the rule
    /// opens in the CEL editor.
    func editSource(in userRules: [CELRuleDefinition]) -> AppProtectionEditSource {
        guard let changed = changedRules(in: userRules).first else { return .wizard(drafts) }
        return .celEditor(changed)
    }

    func changedRules(in userRules: [CELRuleDefinition]) -> [CELRuleDefinition] {
        drafts.compactMap { draft in
            guard let stored = userRules.first(where: { $0.id == draft.id }) else { return nil }
            return stored == FAARuleTranslator.definition(for: draft) ? nil : stored
        }
    }

    private var drafts: [FAARule] {
        snapshotRules ?? []
    }
}
