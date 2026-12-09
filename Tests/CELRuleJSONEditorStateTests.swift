//
//  CELRuleJSONEditorStateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule JSON editor state")
struct CELRuleJSONEditorStateTests {
    private static let ruleID = UUID()
    private static var validText: String { Self.templateText(id: ruleID) }

    private static func templateText(id: UUID) -> String {
        try! CELRuleJSONCodec.encode(CELRuleTemplate.newRuleDefinition(id: id)).get()
    }

    @Test("a rule is not ready to save before a check")
    func notReadyBeforeCheck() {
        let state = CELRuleJSONEditorState(text: Self.validText, target: .newRule)

        #expect(state.checkState == .notChecked)
        #expect(state.definitionToSave == nil)
    }

    @Test("a clean check makes the checked rule ready to save")
    func cleanCheckMakesRuleReady() throws {
        var state = CELRuleJSONEditorState(text: Self.validText, target: .newRule)

        state.check()

        let expected = try CELRuleJSONCodec.decode(Self.validText).get()
        #expect(state.definitionToSave == expected)
    }

    @Test("an edit after a clean check needs a new check")
    func editAfterCheckNeedsNewCheck() {
        var state = CELRuleJSONEditorState(text: Self.validText, target: .newRule)
        state.check()

        state.replaceText(Self.validText + " ")

        #expect(state.checkState == .notChecked)
        #expect(state.definitionToSave == nil)
    }

    @Test("setting the same text keeps the check")
    func sameTextKeepsCheck() {
        var state = CELRuleJSONEditorState(text: Self.validText, target: .newRule)
        state.check()

        state.replaceText(Self.validText)

        #expect(state.definitionToSave != nil)
    }

    @Test("an edit keeps the ID of the rule that was opened")
    func editKeepsOriginalID() {
        var state = CELRuleJSONEditorState(text: Self.validText, target: .existingRule(Self.ruleID))

        state.check()

        #expect(state.definitionToSave?.id == Self.ruleID)
    }

    private static var responsibleReadingText: String {
        validText.replacingOccurrences(
            of: "\"evaluate\" : \"process.signature in ['apple:com.apple.finder'] ? ALLOW : DENY\"",
            with: "\"evaluate\" : \"responsible == null ? DENY : ALLOW\""
        )
    }

    @Test("a clean check sets the cacheability hint")
    func cleanCheckSetsCacheabilityHint() {
        var state = CELRuleJSONEditorState(text: Self.responsibleReadingText, target: .newRule)
        #expect(state.cacheabilityHint == nil)

        state.check()

        #expect(state.cacheabilityHint == .notCacheableForSomeProcesses)
    }

    @Test("a clean check of a process-only rule sets an always cacheable hint")
    func cleanCheckOfProcessOnlyRuleSetsAlwaysCacheable() {
        var state = CELRuleJSONEditorState(text: Self.validText, target: .newRule)

        state.check()

        #expect(state.cacheabilityHint == .alwaysCacheable)
    }

    @Test("an edit after a clean check clears the cacheability hint")
    func editAfterCleanCheckClearsCacheabilityHint() {
        var state = CELRuleJSONEditorState(text: Self.responsibleReadingText, target: .newRule)
        state.check()

        state.replaceText(Self.responsibleReadingText + " ")

        #expect(state.cacheabilityHint == nil)
    }

    @Test("a failed check clears the cacheability hint")
    func failedCheckClearsCacheabilityHint() {
        var state = CELRuleJSONEditorState(text: Self.responsibleReadingText, target: .existingRule(UUID()))

        state.check()

        #expect(state.cacheabilityHint == nil)
    }

    @Test("the cacheability hint does not block save")
    func cacheabilityHintDoesNotBlockSave() {
        var state = CELRuleJSONEditorState(text: Self.responsibleReadingText, target: .newRule)

        state.check()

        #expect(state.cacheabilityHint == .notCacheableForSomeProcesses)
        #expect(state.definitionToSave != nil)
    }

    @Test("an edit that changes the ID fails the check")
    func editThatChangesIDFailsCheck() {
        let otherID = UUID()
        var state = CELRuleJSONEditorState(text: Self.templateText(id: otherID), target: .existingRule(Self.ruleID))

        state.check()

        #expect(state.checkState == .failed("id: this rule's ID is \(Self.ruleID.uuidString) and cannot change. To add a rule with a new ID, use New Rule."))
        #expect(state.definitionToSave == nil)
    }

    @Test("the edit target gives the save mode")
    func editTargetGivesSaveMode() {
        #expect(CELRuleEditTarget.newRule.saveMode == .add)
        #expect(CELRuleEditTarget.existingRule(Self.ruleID).saveMode == .update)
    }

    @Test("a failed check shows the error and is not ready to save")
    func failedCheckShowsError() {
        var state = CELRuleJSONEditorState(text: "{", target: .newRule)

        state.check()

        guard case .failed(let message) = state.checkState else {
            Issue.record("expected a failed check, got \(state.checkState)")
            return
        }
        #expect(message.hasPrefix("Line 1, column "))
        #expect(state.definitionToSave == nil)
    }
}

@Suite("CEL rule JSON error text")
struct CELRuleJSONErrorTextTests {
    @Test("a syntax error shows its line and column")
    func syntaxErrorShowsLineAndColumn() {
        let text = CELRuleJSONErrorText.message(for: .syntax(line: 3, column: 7, message: "Unexpected end of file."))

        #expect(text == "Line 3, column 7: Unexpected end of file.")
    }

    @Test("structure errors show their path")
    func structureErrorsShowPath() {
        #expect(CELRuleJSONErrorText.message(for: .unknownKey(path: "applies.who")) == "applies.who: this key is not part of a rule.")
        #expect(CELRuleJSONErrorText.message(for: .duplicateKey(path: "title")) == "title: this key appears more than once.")
        #expect(CELRuleJSONErrorText.message(for: .missingField(path: "evaluate")) == "evaluate: this field is required.")
        #expect(CELRuleJSONErrorText.message(for: .wrongType(path: "mitre", expected: .array)) == "mitre: expected a list.")
        #expect(CELRuleJSONErrorText.message(for: .invalidValue(path: "id", reason: "\"x\" is not a UUID")) == "id: \"x\" is not a UUID.")
        #expect(CELRuleJSONErrorText.message(for: .celFieldInMetadata(path: "evaluate")) == "evaluate: write this in the CEL editor, not in the JSON.")
    }

    @Test("a CEL error shows the field and the line and column in the expression")
    func celErrorShowsFieldAndLocation() {
        let location = CELSourceLocation(offset: 8, line: 1, column: 9)

        let text = CELRuleJSONErrorText.message(for: .celError(field: "evaluate", .unknownIdentifier("proces", location)))

        #expect(text == "evaluate, line 1, column 9: unknown name \u{201C}proces\u{201D}.")
    }

    @Test("a CEL error with no location shows the field")
    func celErrorWithoutLocationShowsField() {
        let text = CELRuleJSONErrorText.message(for: .celError(field: "evaluate", .wrongResultType(expected: .decision, found: .bool)))

        #expect(text == "evaluate: the expression gives \(CELType.bool), but this field needs \(CELType.decision).")
    }

    @Test("an encode failure says the rule cannot be shown as JSON")
    func encodeFailureCopy() {
        let text = CELRuleJSONErrorText.encodeFailureMessage(for: .invalidValue(path: "authorizationSessionSeconds", reason: "the session length must be a finite number greater than zero"))

        #expect(text == "ClearanceKit cannot show this rule as JSON. authorizationSessionSeconds: the session length must be a finite number greater than zero.")
    }
}
