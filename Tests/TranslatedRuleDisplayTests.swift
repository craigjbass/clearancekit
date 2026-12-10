//
//  TranslatedRuleDisplayTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("Translated rule display")
struct TranslatedRuleDisplayTests {
    private static let legacyNote = "Moves of directories below `**` are not checked (legacy rule)."

    @Test("a stopAtDoubleStar rule shows the legacy note and an allNestedDirectories rule shows none")
    func legacyNoteOnlyForStopAtDoubleStar() {
        let legacyRule = FAARuleTranslator.definition(for: FAARule(protectedPathPrefix: "/Users/**/Secrets", doubleStarParentMatching: .stopAtDoubleStar))
        let currentRule = FAARuleTranslator.definition(for: FAARule(protectedPathPrefix: "/Users/**/Secrets", doubleStarParentMatching: .allNestedDirectories))

        #expect(TranslatedRuleDisplay.legacyNote(for: legacyRule) == Self.legacyNote)
        #expect(TranslatedRuleDisplay.legacyNote(for: currentRule) == nil)
    }

    @Test("every built-in rule's JSON decodes back to an equal definition")
    func builtInRulesRoundTrip() throws {
        for definition in builtinCELRules {
            let text = try CELRuleJSONCodec.encode(definition).get()

            #expect(CELRuleJSONCodec.decode(text) == .success(definition), "\(definition.appliesPath)")
        }
    }

    @Test("every preset rule's JSON decodes back to an equal definition")
    func presetRulesRoundTrip() throws {
        for definition in builtInPresets.flatMap(\.rules) {
            let text = try CELRuleJSONCodec.encode(definition).get()

            #expect(CELRuleJSONCodec.decode(text) == .success(definition), "\(definition.appliesPath)")
        }
    }
}
