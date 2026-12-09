//
//  CELCodeEditorErrorMarkTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL code editor error mark")
struct CELCodeEditorErrorMarkTests {
    private static let document = CELRuleEditorDocument(
        metadataText: "{\n  \"t\": \"🔒\" x\n}",
        appliesWhenText: "true &&\n'🔒' == foo",
        evaluateText: "'🔒' ||\n  y"
    )

    @Test("a metadata line and column marks that character on that line")
    func metadataPosition() {
        let mark = CELCodeEditorErrorMark.of(.metadata(line: 2, column: 12), in: Self.document)
        #expect(mark == CELCodeEditorErrorMark(range: NSRange(location: 14, length: 1), line: 2))
    }

    @Test("an applies when location marks the scalar offset in the applies when text")
    func appliesWhenPosition() {
        let location = CELSourceLocation(offset: 15, line: 2, column: 8)
        let mark = CELCodeEditorErrorMark.of(.appliesWhen(location), in: Self.document)
        #expect(mark == CELCodeEditorErrorMark(range: NSRange(location: 16, length: 1), line: 2))
    }

    @Test("an evaluate location marks the scalar offset in the evaluate text")
    func evaluatePosition() {
        let location = CELSourceLocation(offset: 9, line: 2, column: 3)
        let mark = CELCodeEditorErrorMark.of(.evaluate(location), in: Self.document)
        #expect(mark == CELCodeEditorErrorMark(range: NSRange(location: 10, length: 1), line: 2))
    }

    @Test("an applies when error with no location gives no mark")
    func appliesWhenWithoutLocation() {
        #expect(CELCodeEditorErrorMark.of(.appliesWhen(nil), in: Self.document) == nil)
    }

    @Test("an evaluate error with no location gives no mark")
    func evaluateWithoutLocation() {
        #expect(CELCodeEditorErrorMark.of(.evaluate(nil), in: Self.document) == nil)
    }

    @Test("a field error gives no mark")
    func fieldError() {
        #expect(CELCodeEditorErrorMark.of(.field(path: "mitre[0]"), in: Self.document) == nil)
    }
}
