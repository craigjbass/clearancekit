//
//  TranslatedRuleDisplayTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("Translated rule display")
struct TranslatedRuleDisplayTests {
    private static let legacyNote = "Moves of directories below `**` are not checked (legacy rule)."

    @Test("the translated display uses the path as title and the translator source")
    func translatedDisplayUsesPathAndTranslatorSource() {
        let rule = FAARule(
            protectedPathPrefix: "/Users/*/Secrets",
            allowedSignatures: [ProcessSignature(teamID: "TEAMID1234", signingID: "com.example.app")],
            enforceOnWriteOnly: true,
            authorizationSessionDuration: 900
        )
        let translation = FAARuleTranslator.translate(rule)

        let definition = TranslatedRuleDisplay.definition(for: rule)

        #expect(definition.id == rule.id)
        #expect(definition.title == rule.protectedPathPrefix)
        #expect(definition.appliesPath == rule.protectedPathPrefix)
        #expect(definition.ruleDescription == "")
        #expect(definition.mitreTechniqueIDs.isEmpty)
        #expect(definition.appliesCondition == translation.appliesCondition)
        #expect(definition.evaluation == translation.evaluation)
        #expect(definition.authorizationSessionDuration == rule.authorizationSessionDuration)
    }

    @Test("a stopAtDoubleStar rule shows the legacy note and an allNestedDirectories rule shows none")
    func legacyNoteOnlyForStopAtDoubleStar() {
        let legacyRule = FAARule(protectedPathPrefix: "/Users/**/Secrets", doubleStarParentMatching: .stopAtDoubleStar)
        let currentRule = FAARule(protectedPathPrefix: "/Users/**/Secrets", doubleStarParentMatching: .allNestedDirectories)

        #expect(TranslatedRuleDisplay.legacyNote(for: legacyRule) == Self.legacyNote)
        #expect(TranslatedRuleDisplay.legacyNote(for: currentRule) == nil)
    }

    @Test("every built-in rule's translated JSON decodes back to an equal definition")
    func builtInRulesRoundTrip() throws {
        for rule in faaPolicy {
            let definition = TranslatedRuleDisplay.definition(for: rule)
            let text = try CELRuleJSONCodec.encode(definition).get()

            #expect(CELRuleJSONCodec.decode(text) == .success(definition), "\(rule.protectedPathPrefix)")
        }
    }
}
