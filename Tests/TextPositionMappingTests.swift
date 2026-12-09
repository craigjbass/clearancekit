//
//  TextPositionMappingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("Text position mapping")
struct TextPositionMappingTests {
    @Test("a scalar after a surrogate pair starts after both UTF-16 units")
    func scalarAfterSurrogatePair() {
        #expect(TextPositionMapping.utf16Range(ofScalarOffset: 2, in: "a😀b") == NSRange(location: 3, length: 1))
    }

    @Test("a surrogate pair scalar has a UTF-16 length of 2")
    func surrogatePairScalar() {
        #expect(TextPositionMapping.utf16Range(ofScalarOffset: 1, in: "a😀b") == NSRange(location: 1, length: 2))
    }

    @Test("a combining mark counts as its own scalar")
    func combiningMark() {
        #expect(TextPositionMapping.utf16Range(ofScalarOffset: 2, in: "e\u{301}x") == NSRange(location: 2, length: 1))
    }

    @Test("an offset at the end of the text gives a zero length range")
    func endOfText() {
        #expect(TextPositionMapping.utf16Range(ofScalarOffset: 3, in: "a😀b") == NSRange(location: 4, length: 0))
    }

    @Test("a line and column count CRLF as one character")
    func crlfLineAndColumn() {
        #expect(TextPositionMapping.utf16Range(line: 2, characterColumn: 1, in: "{\r\n}") == NSRange(location: 3, length: 1))
    }

    @Test("a column counts a combining sequence as one character")
    func columnCountsCharacters() {
        #expect(TextPositionMapping.utf16Range(line: 1, characterColumn: 2, in: "e\u{301}xy") == NSRange(location: 2, length: 1))
    }

    @Test("a column on a surrogate pair has a UTF-16 length of 2")
    func columnOnSurrogatePair() {
        #expect(TextPositionMapping.utf16Range(line: 1, characterColumn: 2, in: "a😀b") == NSRange(location: 1, length: 2))
    }

    @Test("a position at the end of the text gives a zero length range")
    func endOfTextLineAndColumn() {
        #expect(TextPositionMapping.utf16Range(line: 2, characterColumn: 2, in: "{\n}") == NSRange(location: 3, length: 0))
    }

    @Test("a CEL token location after CRLF maps to its UTF-16 range")
    func celTokenAfterCRLF() throws {
        let source = "true\r\n&&"
        let tokens = try CELLexer.tokens(of: source).get()
        let andToken = try #require(tokens.first { $0.kind == .and })
        #expect(TextPositionMapping.utf16Range(ofScalarOffset: andToken.location.offset, in: source) == NSRange(location: 6, length: 1))
    }

    @Test("the UTF-16 offset of a scalar offset counts surrogate pairs as 2")
    func utf16Offset() {
        #expect(TextPositionMapping.utf16Offset(ofScalarOffset: 2, in: "a😀b") == 3)
    }

    @Test("sorted scalar offsets convert in one pass")
    func sortedOffsets() {
        #expect(TextPositionMapping.utf16Offsets(ofSortedScalarOffsets: [0, 1, 2], in: "a😀b") == [0, 1, 3])
    }

    @Test("repeated offsets and offsets past the end convert")
    func repeatedAndPastEndOffsets() {
        #expect(TextPositionMapping.utf16Offsets(ofSortedScalarOffsets: [1, 1, 3, 5], in: "a😀b") == [1, 1, 4, 4])
    }
}
