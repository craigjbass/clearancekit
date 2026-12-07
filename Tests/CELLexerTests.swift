import Testing

@Suite("CEL lexer")
struct CELLexerTests {
    @Test("splits a comparison into identifier, dot, operator and string tokens")
    func splitsComparison() throws {
        let kinds = try CELLexer.tokens(of: #"process.team_id == "apple""#).get().map(\.kind)
        #expect(kinds == [.identifier("process"), .dot, .identifier("team_id"), .equal, .stringLiteral("apple"), .end])
    }

    @Test("decodes escapes in double- and single-quoted strings")
    func decodesEscapes() throws {
        let double = try CELLexer.tokens(of: #""a\"b\'c\\d\ne\tfëg""#).get().map(\.kind)
        #expect(double == [.stringLiteral("a\"b'c\\d\ne\tf\u{EB}g"), .end])
        let single = try CELLexer.tokens(of: #"'x\'y\"z'"#).get().map(\.kind)
        #expect(single == [.stringLiteral("x'y\"z"), .end])
    }

    @Test("rejects an invalid escape")
    func rejectsInvalidEscape() {
        let result = CELLexer.tokens(of: #""a\qb""#)
        #expect(result == .failure(.invalidEscape(CELSourceLocation(offset: 2, line: 1, column: 3))))
    }

    @Test("rejects source above the maximum length")
    func rejectsLongSource() {
        let source = String(repeating: "a", count: CELLexer.maximumSourceLength + 1)
        #expect(CELLexer.tokens(of: source) == .failure(.sourceTooLong(limit: 262_144)))
    }

    @Test("reports line and column of an unexpected character")
    func reportsUnexpectedCharacter() {
        let result = CELLexer.tokens(of: "a\n  #")
        #expect(result == .failure(.unexpectedCharacter("#", CELSourceLocation(offset: 4, line: 2, column: 3))))
    }

    @Test("rejects an unterminated string")
    func rejectsUnterminatedString() {
        let result = CELLexer.tokens(of: #"x == "abc"#)
        #expect(result == .failure(.unterminatedString(CELSourceLocation(offset: 5, line: 1, column: 6))))
    }

    @Test("reads 9223372036854775808 as a magnitude and rejects one more")
    func rejectsIntegerOverflow() throws {
        let maximum = try CELLexer.tokens(of: "9223372036854775807").get().map(\.kind)
        #expect(maximum == [.intLiteral(magnitude: UInt64(Int64.max)), .end])
        let minimumMagnitude = try CELLexer.tokens(of: "9223372036854775808").get().map(\.kind)
        #expect(minimumMagnitude == [.intLiteral(magnitude: 9_223_372_036_854_775_808), .end])
        let result = CELLexer.tokens(of: "9223372036854775809")
        #expect(result == .failure(.integerOverflow(CELSourceLocation(offset: 0, line: 1, column: 1))))
    }

    @Test("reads in, true, false and null as keywords")
    func readsKeywords() throws {
        let kinds = try CELLexer.tokens(of: "in true false null inx").get().map(\.kind)
        #expect(kinds == [.inKeyword, .trueLiteral, .falseLiteral, .nullLiteral, .identifier("inx"), .end])
    }

    @Test("reads every operator and punctuation token")
    func readsOperators() throws {
        let kinds = try CELLexer.tokens(of: "== != < <= > >= && || ! ? : . , ( ) [ ]").get().map(\.kind)
        #expect(kinds == [
            .equal, .notEqual, .less, .lessOrEqual, .greater, .greaterOrEqual,
            .and, .or, .not, .question, .colon, .dot, .comma,
            .leftParen, .rightParen, .leftBracket, .rightBracket, .end
        ])
    }

    @Test("decodes a valid unicode escape")
    func decodesUnicodeEscape() throws {
        let kinds = try CELLexer.tokens(of: #""\u00EB""#).get().map(\.kind)
        #expect(kinds == [.stringLiteral("\u{EB}"), .end])
    }

    @Test("rejects a short unicode escape")
    func rejectsShortUnicodeEscape() {
        #expect(CELLexer.tokens(of: #""\u12""#) == .failure(.invalidEscape(CELSourceLocation(offset: 1, line: 1, column: 2))))
    }

    @Test("rejects a non-hexadecimal unicode escape")
    func rejectsNonHexadecimalUnicodeEscape() {
        #expect(CELLexer.tokens(of: #""\u00G1""#) == .failure(.invalidEscape(CELSourceLocation(offset: 1, line: 1, column: 2))))
    }

    @Test("rejects a surrogate unicode escape")
    func rejectsSurrogateUnicodeEscape() {
        #expect(CELLexer.tokens(of: #""\uD800""#) == .failure(.invalidEscape(CELSourceLocation(offset: 1, line: 1, column: 2))))
    }

    @Test("reports a backslash at end of input as an unterminated string at the string start")
    func rejectsTrailingBackslash() {
        #expect(CELLexer.tokens(of: #"x "abc\"#) == .failure(.unterminatedString(CELSourceLocation(offset: 2, line: 1, column: 3))))
    }

    @Test("splits a minus sign from the integer after it")
    func splitsMinus() throws {
        let kinds = try CELLexer.tokens(of: "-1").get().map(\.kind)
        #expect(kinds == [.minus, .intLiteral(magnitude: 1), .end])
    }
}
