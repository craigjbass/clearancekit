//
//  CELHighlightClassifierTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL highlight classifier")
struct CELHighlightClassifierTests {
    @Test("the spans that intersect a range are the spans that share at least one character with the range")
    func spansIntersectingRange() {
        let spans = [
            CELHighlightSpan(range: NSRange(location: 0, length: 4), highlightClass: .variable),
            CELHighlightSpan(range: NSRange(location: 5, length: 3), highlightClass: .field),
            CELHighlightSpan(range: NSRange(location: 10, length: 2), highlightClass: .number),
            CELHighlightSpan(range: NSRange(location: 14, length: 6), highlightClass: .string),
        ]

        let intersecting = CELHighlightClassifier.spans(spans, intersecting: NSRange(location: 7, length: 8))

        #expect(Array(intersecting) == [
            CELHighlightSpan(range: NSRange(location: 5, length: 3), highlightClass: .field),
            CELHighlightSpan(range: NSRange(location: 10, length: 2), highlightClass: .number),
            CELHighlightSpan(range: NSRange(location: 14, length: 6), highlightClass: .string),
        ])
    }

    @Test("no span intersects a range between two spans or after the last span")
    func noSpansIntersectGapOrEnd() {
        let spans = [
            CELHighlightSpan(range: NSRange(location: 0, length: 4), highlightClass: .variable),
            CELHighlightSpan(range: NSRange(location: 10, length: 2), highlightClass: .number),
        ]

        #expect(Array(CELHighlightClassifier.spans(spans, intersecting: NSRange(location: 4, length: 6))) == [])
        #expect(Array(CELHighlightClassifier.spans(spans, intersecting: NSRange(location: 12, length: 5))) == [])
        #expect(Array(CELHighlightClassifier.spans([], intersecting: NSRange(location: 0, length: 5))) == [])
    }

    @Test("a full expression gives exact UTF-16 spans")
    func fullExpression() {
        let spans = CELHighlightClassifier.spans(of: "process.signing_id.startsWith('x😀') && access == WRITE ? ALLOW : DENY")
        #expect(spans == [
            CELHighlightSpan(range: NSRange(location: 0, length: 7), highlightClass: .variable),
            CELHighlightSpan(range: NSRange(location: 7, length: 1), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 8, length: 10), highlightClass: .field),
            CELHighlightSpan(range: NSRange(location: 18, length: 1), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 19, length: 10), highlightClass: .function),
            CELHighlightSpan(range: NSRange(location: 29, length: 1), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 30, length: 5), highlightClass: .string),
            CELHighlightSpan(range: NSRange(location: 35, length: 1), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 37, length: 2), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 40, length: 6), highlightClass: .variable),
            CELHighlightSpan(range: NSRange(location: 47, length: 2), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 50, length: 5), highlightClass: .constant),
            CELHighlightSpan(range: NSRange(location: 56, length: 1), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 58, length: 5), highlightClass: .constant),
            CELHighlightSpan(range: NSRange(location: 64, length: 1), highlightClass: .operatorSymbol),
            CELHighlightSpan(range: NSRange(location: 66, length: 4), highlightClass: .constant)
        ])
    }

    @Test("literal keywords and in are keywords", arguments: ["true", "false", "null", "in"])
    func keywords(word: String) {
        #expect(CELHighlightClassifier.spans(of: word) == [
            CELHighlightSpan(range: NSRange(location: 0, length: word.utf16.count), highlightClass: .keyword)
        ])
    }

    @Test("an integer is a number")
    func number() {
        #expect(CELHighlightClassifier.spans(of: "42") == [
            CELHighlightSpan(range: NSRange(location: 0, length: 2), highlightClass: .number)
        ])
    }

    @Test("an unknown name is an identifier")
    func unknownName() {
        #expect(CELHighlightClassifier.spans(of: "mystery") == [
            CELHighlightSpan(range: NSRange(location: 0, length: 7), highlightClass: .identifier)
        ])
    }

    @Test("every declared variable is a variable")
    func declaredVariables() {
        for name in CELEnvironment.faaRule.variables.keys {
            #expect(CELHighlightClassifier.spans(of: name).map(\.highlightClass) == [.variable], "\(name)")
        }
    }

    @Test("every declared constant is a constant")
    func declaredConstants() {
        for name in CELEnvironment.faaRule.constants.keys {
            #expect(CELHighlightClassifier.spans(of: name).map(\.highlightClass) == [.constant], "\(name)")
        }
    }

    @Test("text after a lexical error has no span")
    func textAfterError() {
        #expect(CELHighlightClassifier.spans(of: "path # access") == [
            CELHighlightSpan(range: NSRange(location: 0, length: 4), highlightClass: .variable)
        ])
    }
}
