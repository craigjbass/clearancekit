//
//  CELRuleListContentTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule list content")
struct CELRuleListContentTests {
    private static func definition(title: String, path: String = "/etc/pam.d") -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: path,
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    private static func failure(
        of definition: CELRuleDefinition,
        source: RuleSource,
        enforcement: CELCompileFailureEnforcement
    ) -> CELRuleCompileFailure {
        CELRuleCompileFailure(
            ruleID: definition.id,
            source: source,
            title: definition.title,
            appliesPath: definition.appliesPath,
            errorText: "unknown identifier",
            enforcement: enforcement
        )
    }

    @Test("managed rules come before user rules and compiled rules are enforced")
    func managedBeforeUserAndCompiledRulesEnforced() {
        let managed = Self.definition(title: "Managed")
        let user = Self.definition(title: "User")

        let content = CELRuleListContent(builtinRules: [], userRules: [user], managedRules: [managed], compileFailures: [], engineMode: .celDecides, presetRules: [])

        #expect(content.entries.map(\.definition) == [managed, user])
        #expect(content.entries.map(\.source) == [.mdm, .user])
        #expect(content.entries.map(\.badge) == [.enforced, .enforced])
    }

    @Test("every rule is not enforced when the CEL engine does not decide")
    func notEnforcedWhenEngineOff() {
        let managed = Self.definition(title: "Managed")
        let user = Self.definition(title: "User")
        let failure = Self.failure(of: user, source: .user, enforcement: .deniesAllAccess)

        let content = CELRuleListContent(builtinRules: [], userRules: [user], managedRules: [managed], compileFailures: [failure], engineMode: .currentEngineDecides, presetRules: [])

        #expect(content.entries.map(\.badge) == [.notEnforced, .notEnforced])
        #expect(content.entries.map(\.compileErrorText) == [nil, "unknown identifier"])
    }

    @Test("a compile failure shows its enforcement and error on the rule")
    func compileFailureShownOnRule() {
        let deniesAll = Self.definition(title: "Bad condition")
        let unenforced = Self.definition(title: "Bad path", path: "relative")

        let content = CELRuleListContent(
            builtinRules: [],
            userRules: [deniesAll, unenforced],
            managedRules: [],
            compileFailures: [
                Self.failure(of: deniesAll, source: .user, enforcement: .deniesAllAccess),
                Self.failure(of: unenforced, source: .user, enforcement: .notEnforced),
            ],
            engineMode: .celDecides,
            presetRules: []
        )

        #expect(content.entries.map(\.badge) == [.deniesAllAccess, .notEnforced])
        #expect(content.entries.map(\.compileErrorText) == ["unknown identifier", "unknown identifier"])
        #expect(content.otherCompileFailures.isEmpty)
    }

    @Test("a compile failure with no listed CEL rule is listed on its own")
    func unmatchedCompileFailureListedSeparately() {
        let user = Self.definition(title: "User")
        let translatedRuleFailure = CELRuleCompileFailure(
            ruleID: UUID(),
            source: .builtin,
            title: "/etc/sudoers.d",
            appliesPath: "/etc/sudoers.d",
            errorText: "expression too tall",
            enforcement: .deniesAllAccess
        )
        let sameIDOtherSource = Self.failure(of: user, source: .mdm, enforcement: .deniesAllAccess)

        let content = CELRuleListContent(
            builtinRules: [],
            userRules: [user],
            managedRules: [],
            compileFailures: [translatedRuleFailure, sameIDOtherSource],
            engineMode: .celDecides,
            presetRules: []
        )

        #expect(content.entries.map(\.badge) == [.enforced])
        #expect(content.otherCompileFailures == [translatedRuleFailure, sameIDOtherSource])
    }

    @Test("built-in rules come first, then managed rules, then user rules")
    func builtinRulesComeFirst() {
        let builtin = Self.definition(title: "Built-in")
        let managed = Self.definition(title: "Managed")
        let user = Self.definition(title: "User")

        let content = CELRuleListContent(
            builtinRules: [builtin],
            userRules: [user],
            managedRules: [managed],
            compileFailures: [],
            engineMode: .celDecides,
            presetRules: []
        )

        #expect(content.entries.map(\.definition) == [builtin, managed, user])
        #expect(content.entries.map(\.source) == [.builtin, .mdm, .user])
    }

    @Test("a user copy of a preset rule that differs from the shipped rule is out of date or edited")
    func driftedPresetCopyIsMarked() {
        let shipped = Self.definition(title: "Preset")
        let edited = CELRuleDefinition(
            id: shipped.id,
            title: shipped.title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: shipped.appliesPath,
            appliesCondition: nil,
            evaluation: "ALLOW",
            authorizationSessionDuration: shipped.authorizationSessionDuration,
            tests: []
        )
        let other = Self.definition(title: "Other")

        let content = CELRuleListContent(
            builtinRules: [],
            userRules: [edited, shipped, other].filter { $0 != shipped },
            managedRules: [],
            compileFailures: [],
            engineMode: .celDecides,
            presetRules: [shipped]
        )

        #expect(content.entries.map(\.presetCopyState) == [.outOfDateOrEdited, .notPresetCopy])
        #expect(PresetCopyState.outOfDateOrEdited.label == "Out of date or edited")
    }

    @Test("a user copy equal to the shipped preset rule is current")
    func currentPresetCopyIsNotMarked() {
        let shipped = Self.definition(title: "Preset")

        let content = CELRuleListContent(
            builtinRules: [],
            userRules: [shipped],
            managedRules: [shipped],
            compileFailures: [],
            engineMode: .celDecides,
            presetRules: [shipped]
        )

        #expect(content.entries.map(\.presetCopyState) == [.notPresetCopy, .matchesPreset])
        #expect(PresetCopyState.matchesPreset.label == nil)
    }

    @Test("badge labels")
    func badgeLabels() {
        #expect(CELRuleEnforcementBadge.enforced.label == "Enforced")
        #expect(CELRuleEnforcementBadge.deniesAllAccess.label == "Denies all access")
        #expect(CELRuleEnforcementBadge.notEnforced.label == "Not enforced")
    }

    @Test("the engine mode follows the cel_engine_decides flag")
    func engineModeFollowsFlag() {
        #expect(CELEngineMode(celEngineDecides: true) == .celDecides)
        #expect(CELEngineMode(celEngineDecides: false) == .currentEngineDecides)
    }
}
