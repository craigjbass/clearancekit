//
//  AppProtectionEditSourceTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("App protection edit source")
struct AppProtectionEditSourceTests {
    private static let draft = FAARule(
        protectedPathPrefix: "/Users/*/Library/Containers/com.example.app",
        allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
    )

    private static func protection(drafts: [FAARule]?) -> AppProtection {
        AppProtection(
            id: UUID(),
            appName: "Example",
            appBundlePath: "/Applications/Example.app",
            bundleID: "com.example.app",
            ruleIDs: (drafts ?? []).map(\.id),
            isEnabled: true,
            snapshotRules: drafts
        )
    }

    private static func edited(_ definition: CELRuleDefinition) -> CELRuleDefinition {
        CELRuleDefinition(
            id: definition.id,
            title: definition.title,
            ruleDescription: definition.ruleDescription,
            mitreTechniqueIDs: definition.mitreTechniqueIDs,
            appliesPath: definition.appliesPath,
            appliesCondition: definition.appliesCondition,
            evaluation: CELAllowClause.allowingProcess(signature: ProcessSignature(teamID: "TEAM2", signingID: "com.example.other"), in: definition.evaluation),
            authorizationSessionDuration: definition.authorizationSessionDuration,
            doubleStarParentMatching: definition.doubleStarParentMatching,
            tests: definition.tests
        )
    }

    @Test("the wizard opens when every stored rule equals the translation of its draft")
    func wizardOpensForUnchangedRules() {
        let stored = FAARuleTranslator.definition(for: Self.draft)

        let source = Self.protection(drafts: [Self.draft]).editSource(in: [stored])

        #expect(source == .wizard([Self.draft]))
    }

    @Test("the CEL editor opens when a stored rule was changed")
    func celEditorOpensForChangedRule() {
        let changed = Self.edited(FAARuleTranslator.definition(for: Self.draft))

        let source = Self.protection(drafts: [Self.draft]).editSource(in: [changed])

        #expect(source == .celEditor(changed))
    }

    @Test("the wizard opens for a protection that is off, because no rule is stored")
    func wizardOpensWhenNoRuleIsStored() {
        let source = Self.protection(drafts: [Self.draft]).editSource(in: [])

        #expect(source == .wizard([Self.draft]))
    }

    @Test("a protection with no drafts opens the wizard with no paths")
    func protectionWithoutDraftsOpensWizard() {
        let source = Self.protection(drafts: nil).editSource(in: [])

        #expect(source == .wizard([]))
    }

    @Test("the changed rules are the stored rules that differ from their drafts")
    func changedRulesDifferFromDrafts() {
        let second = FAARule(protectedPathPrefix: "/Users/*/Library/Group Containers/group.com.example")
        let changed = Self.edited(FAARuleTranslator.definition(for: Self.draft))
        let unchanged = FAARuleTranslator.definition(for: second)

        let protection = Self.protection(drafts: [Self.draft, second])

        #expect(protection.changedRules(in: [unchanged, changed]) == [changed])
    }

    @Test("turning off a protection with a changed rule needs a confirmation")
    func turnOffWithChangedRuleNeedsConfirmation() {
        let changed = Self.edited(FAARuleTranslator.definition(for: Self.draft))

        #expect(Self.protection(drafts: [Self.draft]).turnOff(in: [changed]) == .afterConfirmingEditorChangesAreRemoved)
    }

    @Test("turning off an unchanged protection needs no confirmation")
    func turnOffUnchangedProtectionNeedsNoConfirmation() {
        let stored = FAARuleTranslator.definition(for: Self.draft)

        #expect(Self.protection(drafts: [Self.draft]).turnOff(in: [stored]) == .withoutConfirmation)
    }

    @Test("a stored protection in the existing UserDefaults shape still decodes")
    func storedProtectionStillDecodes() throws {
        let stored = Data(#"[{"id":"7E11E67E-6DC8-46DE-83ED-5CBB50CBEB60","appName":"Example","appBundlePath":"/Applications/Example.app","bundleID":"com.example.app","ruleIDs":[],"isEnabled":false}]"#.utf8)

        let decoded = try JSONDecoder().decode([AppProtection].self, from: stored)

        #expect(decoded.map(\.appName) == ["Example"])
        #expect(decoded.first?.snapshotRules == nil)
    }
}
