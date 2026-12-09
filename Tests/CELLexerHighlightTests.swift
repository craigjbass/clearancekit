//
//  CELLexerHighlightTests.swift
//  clearancekitTests
//

import Testing

@Suite("CEL lexer highlight scan")
struct CELLexerHighlightTests {
    @Test("a valid source gives one token with offsets per lexeme and no error")
    func validSource() {
        let scan = CELLexer.highlightTokens(of: "a == 'x'")
        #expect(scan.tokens == [
            CELHighlightToken(kind: .identifier("a"), startOffset: 0, endOffset: 1),
            CELHighlightToken(kind: .equal, startOffset: 2, endOffset: 4),
            CELHighlightToken(kind: .stringLiteral("x"), startOffset: 5, endOffset: 8)
        ])
        #expect(scan.errorLocation == nil)
    }

    @Test("a lexical error keeps the earlier tokens and reports the error location")
    func lexicalError() {
        let scan = CELLexer.highlightTokens(of: "a # b")
        #expect(scan.tokens == [CELHighlightToken(kind: .identifier("a"), startOffset: 0, endOffset: 1)])
        #expect(scan.errorLocation == CELSourceLocation(offset: 2, line: 1, column: 3))
    }

    @Test("a source over the maximum length gives no tokens and an error at the start")
    func sourceTooLong() {
        let scan = CELLexer.highlightTokens(of: String(repeating: "a", count: CELLexer.maximumSourceLength + 1))
        #expect(scan.tokens == [])
        #expect(scan.errorLocation == CELSourceLocation(offset: 0, line: 1, column: 1))
    }
}
