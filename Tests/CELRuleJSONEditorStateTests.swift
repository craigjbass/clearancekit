//
//  CELRuleJSONEditorStateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule JSON editor state")
struct CELRuleJSONEditorStateTests {
    private static let ruleID = UUID()

    private static func templateDocument(id: UUID = ruleID) -> CELRuleEditorDocument {
        try! CELRuleEditorDocument.split(CELRuleTemplate.newRuleDefinition(id: id)).get()
    }

    private static func document(evaluate: String) -> CELRuleEditorDocument {
        var document = templateDocument()
        document.replace(.evaluate, with: evaluate)
        return document
    }

    private static let responsibleReading = "responsible == null ? DENY : ALLOW"

    private static func templateDefinition(evaluation: String) -> CELRuleDefinition {
        let template = CELRuleTemplate.newRuleDefinition(id: ruleID)
        return CELRuleDefinition(
            id: template.id,
            title: template.title,
            ruleDescription: template.ruleDescription,
            mitreTechniqueIDs: template.mitreTechniqueIDs,
            appliesPath: template.appliesPath,
            appliesCondition: template.appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: template.authorizationSessionDuration,
            tests: []
        )
    }
    private static let ancestorLoop = "process.ancestors.exists(a, a.team_id == 'X') ? ALLOW : DENY"

    private static func failure(of state: CELRuleJSONEditorState) -> CELRuleEditorCheckFailure? {
        guard case .failed(let failure) = state.checkState else { return nil }
        return failure
    }

    private static func passedCheck(of state: CELRuleJSONEditorState) -> CELRuleEditorCheck? {
        guard case .passed(let check) = state.checkState else { return nil }
        return check
    }

    @Test("a rule is not ready to save before a check")
    func notReadyBeforeCheck() {
        let state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)

        #expect(state.checkState == .notChecked)
        #expect(state.definitionToSave == nil)
    }

    @Test("a clean check makes the checked rule ready to save")
    func cleanCheckMakesRuleReady() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)

        state.check()

        #expect(state.definitionToSave == CELRuleTemplate.newRuleDefinition(id: Self.ruleID))
    }

    @Test("an edit after a clean check needs a new check")
    func editClearsCheck() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)
        state.check()

        state.replace(.evaluate, with: "DENY")

        #expect(state.checkState == .notChecked)
        #expect(state.definitionToSave == nil)
    }

    @Test("an edit after a passed check keeps that check for display but not for save")
    func editKeepsLastPassedCheckForDisplay() {
        var state = CELRuleJSONEditorState(document: Self.document(evaluate: Self.responsibleReading), target: .newRule)
        state.check()

        state.replace(.evaluate, with: "DENY")

        #expect(state.lastPassedCheck == CELRuleEditorCheck(
            definition: Self.templateDefinition(evaluation: Self.responsibleReading),
            cacheabilityHint: .notCacheableForSomeProcesses,
            appliesWhenCost: CELCost(fixed: 3, perAncestor: 0),
            evaluateCost: CELCost(fixed: 4, perAncestor: 0),
            testReports: []
        ))
        #expect(state.checkState == .notChecked)
        #expect(state.definitionToSave == nil)
        #expect(state.copyableJSON == nil)
    }

    @Test("a failed check removes the last passed check")
    func failedCheckRemovesLastPassedCheck() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)
        state.check()
        state.replace(.evaluate, with: "DENY &&")

        state.check()

        #expect(state.lastPassedCheck == nil)
    }

    @Test("setting the same text keeps the check")
    func sameTextKeepsCheck() {
        let document = Self.templateDocument()
        var state = CELRuleJSONEditorState(document: document, target: .newRule)
        state.check()

        state.replace(.evaluate, with: document.evaluateText)

        #expect(state.definitionToSave == CELRuleTemplate.newRuleDefinition(id: Self.ruleID))
    }

    @Test("an edit keeps the ID of the rule that was opened")
    func editKeepsOriginalID() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .existingRule(Self.ruleID))

        state.check()

        #expect(state.definitionToSave?.id == Self.ruleID)
    }

    @Test("a clean check of a rule that reads the responsible process sets the hint")
    func cleanCheckSetsCacheabilityHint() {
        var state = CELRuleJSONEditorState(document: Self.document(evaluate: Self.responsibleReading), target: .newRule)

        state.check()

        #expect(Self.passedCheck(of: state)?.cacheabilityHint == .notCacheableForSomeProcesses)
    }

    @Test("a clean check of a process-only rule sets an always cacheable hint")
    func cleanCheckOfProcessOnlyRuleSetsAlwaysCacheable() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)

        state.check()

        #expect(Self.passedCheck(of: state)?.cacheabilityHint == .alwaysCacheable)
    }

    @Test("a failed check of a rule that reads the responsible process has no passed check and so no hint")
    func failedCheckOfResponsibleReadingHasNoPassedCheck() {
        var state = CELRuleJSONEditorState(document: Self.document(evaluate: Self.responsibleReading), target: .existingRule(UUID()))

        state.check()

        #expect(Self.passedCheck(of: state) == nil)
        #expect(Self.failure(of: state)?.location == .field(path: "id"))
    }

    @Test("the cacheability hint does not block save")
    func cacheabilityHintDoesNotBlockSave() {
        var state = CELRuleJSONEditorState(document: Self.document(evaluate: Self.responsibleReading), target: .newRule)

        state.check()

        #expect(state.definitionToSave == Self.templateDefinition(evaluation: Self.responsibleReading))
    }

    @Test("a passed check has the costs of the expressions")
    func passedCheckHasCosts() {
        var withoutCondition = Self.document(evaluate: "ALLOW")
        withoutCondition.replace(.appliesWhen, with: "")
        var simple = CELRuleJSONEditorState(document: withoutCondition, target: .newRule)
        simple.check()
        var looping = CELRuleJSONEditorState(document: Self.document(evaluate: Self.ancestorLoop), target: .newRule)
        looping.check()

        #expect(Self.passedCheck(of: simple)?.evaluateCost == CELCost(fixed: 1, perAncestor: 0))
        #expect(Self.passedCheck(of: simple)?.appliesWhenCost == nil)
        #expect(Self.passedCheck(of: looping)?.evaluateCost == CELCost(fixed: 5, perAncestor: 4))
    }

    @Test("a passed check has the cost of the applies condition")
    func passedCheckHasAppliesWhenCost() {
        var document = Self.templateDocument()
        document.replace(.appliesWhen, with: "true")
        var state = CELRuleJSONEditorState(document: document, target: .newRule)

        state.check()

        #expect(Self.passedCheck(of: state)?.appliesWhenCost == CELCost(fixed: 1, perAncestor: 0))
    }

    @Test("an edit that changes the ID fails the check")
    func changedIDFails() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(id: UUID()), target: .existingRule(Self.ruleID))

        state.check()

        #expect(Self.failure(of: state) == CELRuleEditorCheckFailure(
            location: .field(path: "id"),
            message: "id: this rule's ID is \(Self.ruleID.uuidString) and cannot change. To add a rule with a new ID, use New Rule.",
            canMoveCELFields: false
        ))
        #expect(state.definitionToSave == nil)
    }

    @Test("the edit target gives the save mode")
    func editTargetGivesSaveMode() {
        #expect(CELRuleEditTarget.newRule.saveMode == .add)
        #expect(CELRuleEditTarget.existingRule(Self.ruleID).saveMode == .update)
    }

    @Test("a metadata syntax error fails the check at its line and column")
    func failedCheckShowsError() {
        var document = Self.templateDocument()
        document.replace(.metadata, with: "{")
        var state = CELRuleJSONEditorState(document: document, target: .newRule)

        state.check()

        #expect(Self.failure(of: state) == CELRuleEditorCheckFailure(
            location: .metadata(line: 1, column: 1),
            message: "Line 1, column 1: The data couldn\u{2019}t be read because it isn\u{2019}t in the correct format.",
            canMoveCELFields: false
        ))
        #expect(state.definitionToSave == nil)
    }

    @Test("an evaluate error fails the check in the evaluate area without the field name")
    func evaluateErrorFailsInEvaluateArea() {
        var state = CELRuleJSONEditorState(document: Self.document(evaluate: "proces.signing_id == 'x' ? ALLOW : DENY"), target: .newRule)

        state.check()

        let failure = Self.failure(of: state)
        #expect(failure?.location.area == .evaluate)
        #expect(failure?.message == "line 1, column 1: unknown name \u{201C}proces\u{201D}.")
    }

    @Test("a check for save uses the current texts")
    func checkForSaveUsesCurrentTexts() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)
        state.check()
        state.replace(.evaluate, with: "DENY &&")

        let definition = state.checkForSave()

        #expect(definition == nil)
        guard case .evaluate? = Self.failure(of: state)?.location else {
            Issue.record("expected an evaluate failure, got \(state.checkState)")
            return
        }
    }

    @Test("a check for save works without a live check")
    func checkForSaveWithoutLiveCheck() {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)

        let definition = state.checkForSave()

        #expect(definition == CELRuleTemplate.newRuleDefinition(id: Self.ruleID))
        #expect(state.definitionToSave == definition)
    }

    @Test("a CEL field in the metadata offers a move, and the move gives a new unchecked document")
    func celFieldInMetadataOffersMove() {
        var document = Self.templateDocument()
        let moved = document
        document.replace(.metadata, with: document.metadataText.replacingOccurrences(of: "{", with: "{\"evaluate\": \"\(moved.evaluateText)\",", range: document.metadataText.range(of: "{")))
        var state = CELRuleJSONEditorState(document: document, target: .newRule)

        state.check()

        #expect(Self.failure(of: state)?.canMoveCELFields == true)
        let expectedDocument = document.movingCELFieldsOutOfMetadata()
        state.moveCELFieldsOutOfMetadata()
        #expect(state.checkState == .notChecked)
        #expect(state.document == expectedDocument)
        #expect(state.document != document)
    }

    @Test("a CEL field in the metadata does not offer a move when the other CEL field is not a string")
    func celFieldInMetadataWithNumericConditionOffersNoMove() {
        var document = Self.templateDocument()
        document.replace(.metadata, with: """
            {"id": "\(Self.ruleID.uuidString)", "title": "New rule", "applies": {"path": "/Users/*/Documents/Protected", "when": 5}, "evaluate": "ALLOW"}
            """)
        var state = CELRuleJSONEditorState(document: document, target: .newRule)

        state.check()

        #expect(Self.failure(of: state) == CELRuleEditorCheckFailure(
            location: .field(path: "evaluate"),
            message: "evaluate: write this in the CEL editor, not in the JSON.",
            canMoveCELFields: false
        ))
    }

    @Test("a pasted full rule offers the move when the three texts together are over the size limit")
    func pastedFullRuleOffersMoveOverJoinedLimit() {
        var document = Self.templateDocument()
        let largeDescription = String(repeating: "d", count: 40_000)
        document.replace(.metadata, with: """
            {"id": "\(Self.ruleID.uuidString)", "title": "New rule", "description": "\(largeDescription)", "applies": {"path": "/Users/*/Documents/Protected"}, "evaluate": "ALLOW"}
            """)
        document.replace(.evaluate, with: "ALLOW" + String(repeating: " ", count: 40_000))
        var state = CELRuleJSONEditorState(document: document, target: .newRule)

        state.check()

        #expect(Self.failure(of: state) == CELRuleEditorCheckFailure(
            location: .field(path: "evaluate"),
            message: "evaluate: write this in the CEL editor, not in the JSON.",
            canMoveCELFields: true
        ))
    }

    @Test("the copyable JSON decodes to the checked definition")
    func copyableJSONRoundTrips() throws {
        var state = CELRuleJSONEditorState(document: Self.templateDocument(), target: .newRule)
        #expect(state.copyableJSON == nil)

        state.check()

        let json = try #require(state.copyableJSON)
        #expect(try CELRuleJSONCodec.decode(json).get() == state.definitionToSave)
    }

    @Test("the live check delay is 300 milliseconds")
    func liveCheckDelay() {
        #expect(CELRuleJSONEditorState.liveCheckDelay == .milliseconds(300))
    }

    private static let finderProcess = CELRuleTestProcess(
        path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
        teamID: "apple",
        signingID: "com.apple.finder",
        ancestors: []
    )

    private static func testCase(name: String?, expected: CELRuleTestOutcome) -> CELRuleTestCase {
        CELRuleTestCase(
            name: name,
            event: CELRuleTestEvent(path: "/Users/alice/Documents/Protected/file.txt", access: .write, operation: .open),
            process: finderProcess,
            responsible: nil,
            expected: expected
        )
    }

    private static func documentWithTests(_ tests: [CELRuleTestCase]) -> CELRuleEditorDocument {
        let template = CELRuleTemplate.newRuleDefinition(id: ruleID)
        let definition = CELRuleDefinition(
            id: template.id,
            title: template.title,
            ruleDescription: template.ruleDescription,
            mitreTechniqueIDs: template.mitreTechniqueIDs,
            appliesPath: template.appliesPath,
            appliesCondition: template.appliesCondition,
            evaluation: template.evaluation,
            authorizationSessionDuration: template.authorizationSessionDuration,
            tests: tests
        )
        return try! CELRuleEditorDocument.split(definition).get()
    }

    private static func checkedState(of tests: [CELRuleTestCase]) -> CELRuleJSONEditorState {
        var state = CELRuleJSONEditorState(document: documentWithTests(tests), target: .newRule)
        state.check()
        return state
    }

    @Test("a text change clears the failed test case mark until the next check")
    func textChangeClearsFailedTestMark() {
        var state = Self.checkedState(of: [Self.testCase(name: "Finder is denied", expected: .deny)])
        #expect(state.failedTestMark != nil)

        state.replace(.evaluate, with: "DENY")

        #expect(state.failedTestMark == nil)
    }

    @Test("a failing test case blocks save but keeps the JSON copyable")
    func failingTestCaseBlocksSave() {
        let state = Self.checkedState(of: [Self.testCase(name: "Finder is denied", expected: .deny)])

        #expect(state.definitionToSave == nil)
        #expect(state.copyableJSON != nil)
        let reports = Self.passedCheck(of: state)?.testReports
        #expect(reports?.count == 1)
        #expect(reports?.first?.expected == .deny)
        #expect(reports?.first?.result == .failed(actual: .allow))
        #expect(state.failedTestReports.count == 1)
    }

    @Test("test cases that all pass leave the rule ready to save with its test cases")
    func passingTestCasesLeaveRuleReady() {
        let tests = [Self.testCase(name: "Finder is allowed", expected: .allow)]
        let state = Self.checkedState(of: tests)

        #expect(state.definitionToSave?.tests == tests)
        #expect(state.failedTestReports.isEmpty)
        #expect(Self.passedCheck(of: state)?.testReports.map(\.result) == [.passed])
    }

    @Test("a rule with no test cases has no reports")
    func noTestCasesNoReports() {
        let state = Self.checkedState(of: [])

        #expect(Self.passedCheck(of: state)?.testReports == [])
    }

    @Test("checking for save after a text change that fails a test case returns nil")
    func checkForSaveReturnsNilWhenTestCaseFails() {
        var state = CELRuleJSONEditorState(
            document: Self.documentWithTests([Self.testCase(name: "Finder is allowed", expected: .allow)]),
            target: .newRule
        )
        #expect(state.checkForSave() != nil)

        state.replace(.evaluate, with: "DENY")

        #expect(state.checkForSave() == nil)
        #expect(state.failedTestReports.count == 1)
    }

    @Test("the report label is the name, or tests[index] when the name is absent or empty")
    func reportLabels() {
        let state = Self.checkedState(of: [
            Self.testCase(name: "Named", expected: .deny),
            Self.testCase(name: "", expected: .deny),
            Self.testCase(name: nil, expected: .deny)
        ])

        #expect(state.failedTestReports.map(\.label) == ["Named", "tests[1]", "tests[2]"])
        #expect(state.failedTestReports.map(\.index) == [0, 1, 2])
    }

    @Test("the report location is the line and column of the test case in the JSON")
    func reportLocation() {
        let state = Self.checkedState(of: [
            Self.testCase(name: "First", expected: .allow),
            Self.testCase(name: "Second", expected: .deny)
        ])

        #expect(state.failedTestReports.map(\.location) == [.metadata(line: 26, column: 5)])
    }

    @Test("a failed test case leaves the cost lines and cacheability hint as they are without tests")
    func failedTestCaseKeepsCostLines() {
        let withFailure = Self.passedCheck(of: Self.checkedState(of: [Self.testCase(name: "x", expected: .deny)]))
        let withoutTests = Self.passedCheck(of: Self.checkedState(of: []))

        #expect(withFailure?.cacheabilityHint == withoutTests?.cacheabilityHint)
        #expect(withFailure?.appliesWhenCost == withoutTests?.appliesWhenCost)
        #expect(withFailure?.evaluateCost == withoutTests?.evaluateCost)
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

    @Test("an area message drops the field name from a CEL error")
    func areaMessageDropsFieldName() {
        let located = CELRuleJSONErrorText.areaMessage(for: .celError(field: "evaluate", .unknownIdentifier("proces", CELSourceLocation(offset: 8, line: 1, column: 9))))
        let unlocated = CELRuleJSONErrorText.areaMessage(for: .celError(field: "evaluate", .wrongResultType(expected: .decision, found: .bool)))

        #expect(located == "line 1, column 9: unknown name \u{201C}proces\u{201D}.")
        #expect(unlocated == "the expression gives \(CELType.bool), but this field needs \(CELType.decision).")
    }

    @Test("an area message keeps the text of other errors")
    func areaMessageKeepsOtherText() {
        #expect(CELRuleJSONErrorText.areaMessage(for: .missingField(path: "evaluate")) == "evaluate: this field is required.")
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

    @Test("a failed test case line names the case, the expected result and the actual result")
    func failedTestCaseLine() {
        let report = CELRuleEditorTestReport(index: 0, label: "blocks ssh", expected: .deny, result: .failed(actual: .requireAuthorization), location: .field(path: "tests[0]"))

        #expect(CELRuleJSONErrorText.testReportLine(for: report) == "blocks ssh: expected DENY, got REQUIRE_AUTHORIZATION.")
    }

    @Test("a test case that could not run shows the engine error")
    func runFailedTestCaseLine() {
        let report = CELRuleEditorTestReport(index: 1, label: "tests[1]", expected: .allow, result: .runFailed(.evaluationFailed("boom")), location: .field(path: "tests[1]"))
        let line = CELRuleJSONErrorText.testReportLine(for: report)

        #expect(line?.hasPrefix("tests[1]: the rule failed to run: ") == true)
    }

    @Test("a passed test case has no line")
    func passedTestCaseHasNoLine() {
        let report = CELRuleEditorTestReport(index: 0, label: "tests[0]", expected: .notApplicable, result: .passed, location: .field(path: "tests[0]"))

        #expect(CELRuleJSONErrorText.testReportLine(for: report) == nil)
        #expect(CELRuleJSONErrorText.passedTestsLine(count: 1) == "1 test case passed.")
        #expect(CELRuleJSONErrorText.passedTestsLine(count: 3) == "3 test cases passed.")
    }
}
