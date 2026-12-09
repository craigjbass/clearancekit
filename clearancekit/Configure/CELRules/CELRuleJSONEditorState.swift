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
                label: Self.label(of: pair.0, at: index),
                expected: pair.0.expected,
                result: pair.1,
                location: location(of: pair.1, at: index)
            )
        }
    }

    private static func label(of testCase: CELRuleTestCase, at index: Int) -> String {
        guard let name = testCase.name, !name.isEmpty else { return "tests[\(index)]" }
        return name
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

enum CELRuleJSONErrorText {
    static func message(for error: CELRuleJSONError) -> String {
        switch error {
        case .syntax(let line, let column, let message):
            return "Line \(line), column \(column): \(message)"
        case .unknownKey(let path):
            return "\(path): this key is not part of a rule."
        case .duplicateKey(let path):
            return "\(path): this key appears more than once."
        case .missingField(let path):
            return "\(path): this field is required."
        case .wrongType(let path, let expected):
            return "\(path): expected \(typeName(expected))."
        case .invalidValue(let path, let reason):
            return "\(path): \(reason)."
        case .celError(let field, let celError):
            return celMessage(field: field, celError)
        case .celFieldInMetadata(let path):
            return "\(path): write this in the CEL editor, not in the JSON."
        }
    }

    static func areaMessage(for error: CELRuleJSONError) -> String {
        guard case .celError(_, let celError) = error else { return message(for: error) }
        return celDetail(celError)
    }

    static func testReportLine(for report: CELRuleEditorTestReport) -> String? {
        switch report.result {
        case .passed:
            return nil
        case .failed(let actual):
            return "\(report.label): expected \(outcomeName(report.expected)), got \(outcomeName(actual))."
        case .runFailed(let celError):
            return "\(report.label): the rule failed to run: \(celDetail(celError))"
        }
    }

    static func passedTestsLine(count: Int) -> String {
        count == 1 ? "1 test case passed." : "\(count) test cases passed."
    }

    private static func outcomeName(_ outcome: CELRuleTestOutcome) -> String {
        switch outcome {
        case .allow: return "ALLOW"
        case .deny: return "DENY"
        case .requireAuthorization: return "REQUIRE_AUTHORIZATION"
        case .notApplicable: return "NOT_APPLICABLE"
        }
    }

    static func changedIDMessage(originalID: UUID) -> String {
        "id: this rule's ID is \(originalID.uuidString) and cannot change. To add a rule with a new ID, use New Rule."
    }

    static func encodeFailureMessage(for error: CELRuleJSONError) -> String {
        "ClearanceKit cannot show this rule as JSON. \(message(for: error))"
    }

    private static func typeName(_ type: CELRuleJSONType) -> String {
        switch type {
        case .object: return "an object"
        case .string: return "a string"
        case .array: return "a list"
        case .number: return "a number"
        }
    }

    private static func celMessage(field: String, _ error: CELError) -> String {
        let detail = celDetail(error)
        guard error.sourceLocation != nil else { return "\(field): \(detail)" }
        return "\(field), \(detail)"
    }

    private static func celDetail(_ error: CELError) -> String {
        let reason = CELErrorText.reason(for: error)
        guard let location = error.sourceLocation else { return "\(reason)." }
        return "line \(location.line), column \(location.column): \(reason)."
    }
}

private enum CELErrorText {
    static func reason(for error: CELError) -> String {
        switch error {
        case .sourceTooLong(let limit): return "the expression is longer than \(limit) characters"
        case .unexpectedCharacter(let character, _): return "unexpected character \u{201C}\(character)\u{201D}"
        case .unterminatedString: return "a string is not closed"
        case .invalidEscape: return "a string has an escape sequence that is not valid"
        case .integerOverflow: return "a number is too large"
        case .unexpectedToken(let kind, _): return "unexpected \(kind)"
        case .nestingTooDeep(let limit, _): return "the expression nests deeper than \(limit) levels"
        case .expressionTooTall(let limit, _): return "the expression is more than \(limit) levels deep"
        case .unknownIdentifier(let name, _): return "unknown name \u{201C}\(name)\u{201D}"
        case .unknownField(let name, _): return "unknown field \u{201C}\(name)\u{201D}"
        case .unknownFunction(let name, _): return "unknown function \u{201C}\(name)\u{201D}"
        case .typeMismatch(let expected, let found, _): return "expected \(expected), found \(found)"
        case .unsupportedFeature(let feature, _): return "\(feature) is not supported"
        case .evaluationFailed(let message): return message
        case .costLimitExceeded: return "the expression costs too much to evaluate"
        case .internalInvariant(let message): return "internal error: \(message)"
        case .wrongResultType(let expected, let found): return "the expression gives \(found), but this field needs \(expected)"
        }
    }
}
