//
//  TextLineBreakRuleTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("Text line break rule")
struct TextLineBreakRuleTests {
    private static let mixedBreaks = "a\nb\rc\r\nd\u{2028}e\u{2029}f\u{0B}g\u{0C}h\u{85}i"

    @Test("the JSON rule counts every character that Character.isNewline accepts, and CR LF once")
    func jsonRuleCountsUnicodeNewlines() {
        let text = Self.mixedBreaks as NSString

        let count = TextLineBreakRule.json.lineBreakCount(in: text, range: NSRange(location: 0, length: text.length))

        #expect(count == 8)
        #expect(count == Self.mixedBreaks.filter(\.isNewline).count)
    }

    @Test("the CEL rule counts line feeds only")
    func celRuleCountsLineFeeds() {
        let text = Self.mixedBreaks as NSString

        let count = TextLineBreakRule.cel.lineBreakCount(in: text, range: NSRange(location: 0, length: text.length))

        #expect(count == 2)
    }

    @Test("a count in part of the text counts only the breaks in that part")
    func countInRange() {
        let text = "a\rb\r\nc\nd" as NSString

        #expect(TextLineBreakRule.json.lineBreakCount(in: text, range: NSRange(location: 0, length: 3)) == 1)
        #expect(TextLineBreakRule.json.lineBreakCount(in: text, range: NSRange(location: 2, length: 4)) == 1)
        #expect(TextLineBreakRule.json.lineBreakCount(in: text, range: NSRange(location: 5, length: 3)) == 1)
    }

    @Test("a line starts at the text start and after a line break, but not between CR and LF")
    func lineStarts() {
        let text = "a\r\nb\rc" as NSString

        #expect(TextLineBreakRule.json.startsLine(at: 0, in: text))
        #expect(!TextLineBreakRule.json.startsLine(at: 1, in: text))
        #expect(!TextLineBreakRule.json.startsLine(at: 2, in: text))
        #expect(TextLineBreakRule.json.startsLine(at: 3, in: text))
        #expect(TextLineBreakRule.json.startsLine(at: 5, in: text))
        #expect(!TextLineBreakRule.cel.startsLine(at: 5, in: text))
        #expect(TextLineBreakRule.cel.startsLine(at: 3, in: text))
    }
}
