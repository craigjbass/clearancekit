//
//  CELRuleJSONEditorState.swift
//  clearancekit
//

import Foundation

struct CELRuleEditorTestReport: Equatable {
    let index: Int
    let label: String
    let expected: CELRuleTestOutcome
    let result: CELRuleTestResult
    let location: CELRuleEditorErrorLocation
}

struct CELRuleEditorCheck: Equatable {
    let definition: CELRuleDefinition
    let cacheabilityHint: CELCacheabilityHint
    let appliesWhenCost: CELCost?
    let evaluateCost: CELCost
    let testReports: [CELRuleEditorTestReport]

    var failedTestReports: [CELRuleEditorTestReport] {
        testReports.filter { $0.result != .passed }
    }
}

struct CELRuleEditorCheckFailure: Equatable {
    let location: CELRuleEditorErrorLocation
    let message: String
    let canMoveCELFields: Bool
}

enum CELRuleJSONCheckState: Equatable {
    case notChecked
    case passed(CELRuleEditorCheck)
    case failed(CELRuleEditorCheckFailure)
}

enum CELRuleEditTarget: Equatable {
    case newRule
    case existingRule(UUID)

    var saveMode: CELRuleSaveMode {
        switch self {
        case .newRule: return .add
        case .existingRule: return .update
        }
    }
}

struct CELRuleEditorSession: Identifiable {
    let id = UUID()
    let target: CELRuleEditTarget
    let document: CELRuleEditorDocument
}

/// The three texts of the rule editor and the result of the last check. Any
/// change to a text clears the check, so a passed check always belongs to the
/// current texts. The last passed check stays for display until a check fails.
struct CELRuleJSONEditorState {
    static let liveCheckDelay: Duration = .milliseconds(300)

    private(set) var document: CELRuleEditorDocument
    private(set) var checkState: CELRuleJSONCheckState = .notChecked
    private(set) var lastPassedCheck: CELRuleEditorCheck?
    private let target: CELRuleEditTarget

    init(document: CELRuleEditorDocument, target: CELRuleEditTarget) {
        self.document = document
        self.target = target
    }

    var definitionToSave: CELRuleDefinition? {
        guard let check = Self.passedCheck(in: checkState), check.failedTestReports.isEmpty else { return nil }
        return check.definition
    }

    var failedTestReports: [CELRuleEditorTestReport] {
        Self.passedCheck(in: checkState)?.failedTestReports ?? []
    }

    var failedTestMark: CELRuleEditorErrorLocation? {
        failedTestReports.first?.location
    }

    var copyableJSON: String? {
        guard let definition = Self.passedCheck(in: checkState)?.definition else { return nil }
        guard case .success(let json) = CELRuleJSONCodec.encode(definition) else { return nil }
        return json
    }

    mutating func replace(_ area: CELRuleEditorArea, with text: String) {
        guard text != document.text(of: area) else { return }
        document.replace(area, with: text)
        checkState = .notChecked
    }

    mutating func check() {
        let decoded = CELRuleJSONCodec.decodeCompiled(
            metadata: document.metadataText,
            appliesWhen: document.appliesWhenText,
            evaluate: document.evaluateText
        )
        switch decoded {
        case .success(let compiled):
            checkState = checkedState(of: compiled)
        case .failure(let error):
            checkState = .failed(failure(for: error))
        }
        lastPassedCheck = Self.passedCheck(in: checkState)
    }

    mutating func checkForSave() -> CELRuleDefinition? {
        check()
        return definitionToSave
    }

    mutating func moveCELFieldsOutOfMetadata() {
        guard let moved = document.movingCELFieldsOutOfMetadata() else { return }
        document = moved
        checkState = .notChecked
    }

    private static func passedCheck(in checkState: CELRuleJSONCheckState) -> CELRuleEditorCheck? {
        guard case .passed(let check) = checkState else { return nil }
        return check
    }

    private func checkedState(of compiled: CompiledCELRuleDocument) -> CELRuleJSONCheckState {
        if case .existingRule(let originalID) = target, compiled.definition.id != originalID {
            return .failed(CELRuleEditorCheckFailure(
                location: .field(path: "id"),
                message: CELRuleJSONErrorText.changedIDMessage(originalID: originalID),
                canMoveCELFields: false
            ))
        }
        return .passed(CELRuleEditorCheck(
            definition: compiled.definition,
            cacheabilityHint: CELCacheabilityHint(for: compiled.rule),
            appliesWhenCost: compiled.rule.appliesCondition?.cost,
            evaluateCost: compiled.rule.evaluation.cost,
            testReports: testReports(of: compiled)
        ))
    }

    private func testReports(of compiled: CompiledCELRuleDocument) -> [CELRuleEditorTestReport] {
        let tests = compiled.definition.tests
        let results = CELRuleTestRunner.run(tests, against: compiled.rule)
        return zip(tests, results).enumerated().map { index, pair in
            CELRuleEditorTestReport(
                index: index,
                label: CELRuleJSONErrorText.testCaseLabel(of: pair.0, at: index),
                expected: pair.0.expected,
                result: pair.1,
                location: location(of: pair.1, at: index)
            )
        }
    }

    private func location(of result: CELRuleTestResult, at index: Int) -> CELRuleEditorErrorLocation {
        guard result != .passed else { return .field(path: "tests[\(index)]") }
        return locationInMetadata(ofTestCaseAt: index)
    }

    private func locationInMetadata(ofTestCaseAt index: Int) -> CELRuleEditorErrorLocation {
        let metadata = document.metadataText
        guard let offset = CELRuleJSONKeyScanner.offsetOfElement(index, inTopLevelArray: "tests", in: metadata) else {
            return .field(path: "tests[\(index)]")
        }
        let position = CELRuleJSONCodec.lineAndColumn(ofUTF8Offset: offset, in: metadata)
        return .metadata(line: position.line, column: position.column)
    }

    private func failure(for error: CELRuleJSONError) -> CELRuleEditorCheckFailure {
        CELRuleEditorCheckFailure(
            location: CELRuleEditorErrorLocation.of(error),
            message: CELRuleJSONErrorText.areaMessage(for: error),
            canMoveCELFields: offersMove(for: error)
        )
    }

    private func offersMove(for error: CELRuleJSONError) -> Bool {
        guard case .celFieldInMetadata = error else { return false }
        return document.movingCELFieldsOutOfMetadata() != nil
    }
}

extension CELRuleJSONErrorText {
    static func areaMessage(for error: CELRuleJSONError) -> String {
        guard case .celError(_, let celError) = error else { return message(for: error) }
        return celDetail(celError)
    }

    static func testReportLine(for report: CELRuleEditorTestReport) -> String? {
        testResultLine(label: report.label, expected: report.expected, result: report.result)
    }

    static func passedTestsLine(count: Int) -> String {
        count == 1 ? "1 test case passed." : "\(count) test cases passed."
    }

    static func changedIDMessage(originalID: UUID) -> String {
        "id: this rule's ID is \(originalID.uuidString) and cannot change. To add a rule with a new ID, use New Rule."
    }

    static func encodeFailureMessage(for error: CELRuleJSONError) -> String {
        "ClearanceKit cannot show this rule as JSON. \(message(for: error))"
    }
}
