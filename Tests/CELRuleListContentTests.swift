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

        let content = CELRuleListContent(userRules: [user], managedRules: [managed], compileFailures: [], engineMode: .celDecides)

        #expect(content.entries.map(\.definition) == [managed, user])
        #expect(content.entries.map(\.source) == [.mdm, .user])
        #expect(content.entries.map(\.badge) == [.enforced, .enforced])
    }

    @Test("every rule is not enforced when the CEL engine does not decide")
    func notEnforcedWhenEngineOff() {
        let managed = Self.definition(title: "Managed")
        let user = Self.definition(title: "User")
        let failure = Self.failure(of: user, source: .user, enforcement: .deniesAllAccess)

        let content = CELRuleListContent(userRules: [user], managedRules: [managed], compileFailures: [failure], engineMode: .currentEngineDecides)

        #expect(content.entries.map(\.badge) == [.notEnforced, .notEnforced])
        #expect(content.entries.map(\.compileErrorText) == [nil, "unknown identifier"])
    }

    @Test("a compile failure shows its enforcement and error on the rule")
    func compileFailureShownOnRule() {
        let deniesAll = Self.definition(title: "Bad condition")
        let unenforced = Self.definition(title: "Bad path", path: "relative")

        let content = CELRuleListContent(
            userRules: [deniesAll, unenforced],
            managedRules: [],
            compileFailures: [
                Self.failure(of: deniesAll, source: .user, enforcement: .deniesAllAccess),
                Self.failure(of: unenforced, source: .user, enforcement: .notEnforced),
            ],
            engineMode: .celDecides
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
            userRules: [user],
            managedRules: [],
            compileFailures: [translatedRuleFailure, sameIDOtherSource],
            engineMode: .celDecides
        )

        #expect(content.entries.map(\.badge) == [.enforced])
        #expect(content.otherCompileFailures == [translatedRuleFailure, sameIDOtherSource])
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
