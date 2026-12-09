//
//  CELRuleEditorErrorLocationTests.swift
//  clearancekitTests
//

import Testing

@Suite("CEL rule editor error location")
struct CELRuleEditorErrorLocationTests {
    private static let location = CELSourceLocation(offset: 4, line: 1, column: 5)
    private static let celError = CELError.unknownIdentifier("foo", location)

    @Test("a syntax error maps to a metadata line and column")
    func syntaxError() {
        let error = CELRuleJSONError.syntax(line: 3, column: 7, message: "bad")
        #expect(CELRuleEditorErrorLocation.of(error) == .metadata(line: 3, column: 7))
    }

    @Test("a JSON field error maps to its path")
    func fieldError() {
        #expect(CELRuleEditorErrorLocation.of(.unknownKey(path: "x")) == .field(path: "x"))
        #expect(CELRuleEditorErrorLocation.of(.duplicateKey(path: "y")) == .field(path: "y"))
        #expect(CELRuleEditorErrorLocation.of(.missingField(path: "z")) == .field(path: "z"))
        #expect(CELRuleEditorErrorLocation.of(.wrongType(path: "w", expected: .string)) == .field(path: "w"))
        #expect(CELRuleEditorErrorLocation.of(.invalidValue(path: "v", reason: "r")) == .field(path: "v"))
    }

    @Test("a CEL error in applies.when maps to the applies when location")
    func appliesWhenError() {
        let error = CELRuleJSONError.celError(field: "applies.when", Self.celError)
        #expect(CELRuleEditorErrorLocation.of(error) == .appliesWhen(Self.location))
    }

    @Test("a CEL error in evaluate maps to the evaluate location")
    func evaluateError() {
        let error = CELRuleJSONError.celError(field: "evaluate", Self.celError)
        #expect(CELRuleEditorErrorLocation.of(error) == .evaluate(Self.location))
    }

    @Test("a CEL error without a location maps to a nil location")
    func evaluateErrorWithoutLocation() {
        let error = CELRuleJSONError.celError(field: "evaluate", .costLimitExceeded(.zero, .faaRule))
        #expect(CELRuleEditorErrorLocation.of(error) == .evaluate(nil))
    }

    @Test("a CEL field in metadata maps to its path")
    func celFieldInMetadata() {
        #expect(CELRuleEditorErrorLocation.of(.celFieldInMetadata(path: "evaluate")) == .field(path: "evaluate"))
    }

    @Test("each location belongs to an editor area")
    func areas() {
        #expect(CELRuleEditorErrorLocation.metadata(line: 1, column: 1).area == .metadata)
        #expect(CELRuleEditorErrorLocation.field(path: "x").area == .metadata)
        #expect(CELRuleEditorErrorLocation.appliesWhen(nil).area == .appliesWhen)
        #expect(CELRuleEditorErrorLocation.evaluate(nil).area == .evaluate)
    }
}
