//
//  CELCodeEditorErrorMark.swift
//  clearancekit
//

import Foundation

/// The red underline range and the red line number that a code editor shows
/// for the position of a failed check.
struct CELCodeEditorErrorMark: Equatable {
    let range: NSRange
    let line: Int

    static func of(_ location: CELRuleEditorErrorLocation, in document: CELRuleEditorDocument) -> CELCodeEditorErrorMark? {
        switch location {
        case .metadata(let line, let column):
            let range = TextPositionMapping.utf16Range(line: line, characterColumn: column, in: document.metadataText)
            return CELCodeEditorErrorMark(range: range, line: line)
        case .appliesWhen(let sourceLocation):
            return sourceLocation.map { mark(of: $0, in: document.appliesWhenText) }
        case .evaluate(let sourceLocation):
            return sourceLocation.map { mark(of: $0, in: document.evaluateText) }
        case .field:
            return nil
        }
    }

    private static func mark(of sourceLocation: CELSourceLocation, in text: String) -> CELCodeEditorErrorMark {
        let range = TextPositionMapping.utf16Range(ofScalarOffset: sourceLocation.offset, in: text)
        return CELCodeEditorErrorMark(range: range, line: sourceLocation.line)
    }
}
