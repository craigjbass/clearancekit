struct CELLexer {
    static let maximumSourceLength = 262_144

    static func tokens(of source: String) -> Result<[CELToken], CELError> {
        guard source.unicodeScalars.count <= maximumSourceLength else {
            return .failure(.sourceTooLong(limit: maximumSourceLength))
        }
        var scanner = CELScanner(scalars: Array(source.unicodeScalars))
        return scanner.scanAll()
    }

    static func highlightTokens(of source: String) -> CELHighlightScan {
        guard source.unicodeScalars.count <= maximumSourceLength else {
            return CELHighlightScan(tokens: [], errorLocation: CELSourceLocation(offset: 0, line: 1, column: 1))
        }
        var scanner = CELScanner(scalars: Array(source.unicodeScalars))
        return scanner.scanForHighlight()
    }
}

private struct CELScanner {
    private static let maximumIntegerMagnitude = UInt64(Int64.max) + 1
    private static let hexadecimalRadix = 16
    private static let unicodeEscapeDigitCount = 4
    private static let keywords: [String: CELTokenKind] = [
        "in": .inKeyword,
        "true": .trueLiteral,
        "false": .falseLiteral,
        "null": .nullLiteral
    ]

    private let scalars: [Unicode.Scalar]
    private var index = 0
    private var line = 1
    private var column = 1

    init(scalars: [Unicode.Scalar]) {
        self.scalars = scalars
    }

    mutating func scanAll() -> Result<[CELToken], CELError> {
        var tokens: [CELToken] = []
        while true {
            skipWhitespace()
            let location = currentLocation
            guard let scalar = peek() else {
                tokens.append(CELToken(kind: .end, location: location))
                return .success(tokens)
            }
            switch scanToken(startingWith: scalar, at: location) {
            case .success(let token): tokens.append(token)
            case .failure(let error): return .failure(error)
            }
        }
    }

    mutating func scanForHighlight() -> CELHighlightScan {
        var tokens: [CELHighlightToken] = []
        while true {
            skipWhitespace()
            let location = currentLocation
            guard let scalar = peek() else {
                return CELHighlightScan(tokens: tokens, errorLocation: nil)
            }
            switch scanToken(startingWith: scalar, at: location) {
            case .success(let token):
                tokens.append(CELHighlightToken(kind: token.kind, startOffset: location.offset, endOffset: index))
            case .failure(let error):
                return CELHighlightScan(tokens: tokens, errorLocation: Self.location(of: error) ?? location)
            }
        }
    }

    private static func location(of error: CELError) -> CELSourceLocation? {
        switch error {
        case .unexpectedCharacter(_, let location),
             .unterminatedString(let location),
             .invalidEscape(let location),
             .integerOverflow(let location):
            return location
        default:
            return nil
        }
    }

    private var currentLocation: CELSourceLocation {
        CELSourceLocation(offset: index, line: line, column: column)
    }

    private func peek(offsetBy distance: Int = 0) -> Unicode.Scalar? {
        let position = index + distance
        guard position < scalars.count else { return nil }
        return scalars[position]
    }

    @discardableResult
    private mutating func advance() -> Unicode.Scalar? {
        guard let scalar = peek() else { return nil }
        index += 1
        guard scalar == "\n" else {
            column += 1
            return scalar
        }
        line += 1
        column = 1
        return scalar
    }

    private mutating func skipWhitespace() {
        while let scalar = peek(), Self.isWhitespace(scalar) {
            advance()
        }
    }

    private mutating func scanToken(startingWith scalar: Unicode.Scalar, at location: CELSourceLocation) -> Result<CELToken, CELError> {
        if Self.isIdentifierStart(scalar) {
            return .success(CELToken(kind: scanWord(), location: location))
        }
        if Self.isDigit(scalar) {
            return scanInteger(at: location)
        }
        if scalar == "\"" || scalar == "'" {
            return scanString(quote: scalar, at: location)
        }
        guard let kind = scanOperator(startingWith: scalar) else {
            return .failure(.unexpectedCharacter(Character(scalar), location))
        }
        return .success(CELToken(kind: kind, location: location))
    }

    private mutating func scanWord() -> CELTokenKind {
        var word = String.UnicodeScalarView()
        while let scalar = peek(), Self.isIdentifierPart(scalar) {
            word.append(scalar)
            advance()
        }
        let text = String(word)
        return Self.keywords[text] ?? .identifier(text)
    }

    private mutating func scanInteger(at location: CELSourceLocation) -> Result<CELToken, CELError> {
        var digits = String.UnicodeScalarView()
        while let scalar = peek(), Self.isDigit(scalar) {
            digits.append(scalar)
            advance()
        }
        guard let magnitude = UInt64(String(digits)), magnitude <= Self.maximumIntegerMagnitude else {
            return .failure(.integerOverflow(location))
        }
        return .success(CELToken(kind: .intLiteral(magnitude: magnitude), location: location))
    }

    private mutating func scanString(quote: Unicode.Scalar, at location: CELSourceLocation) -> Result<CELToken, CELError> {
        advance()
        var content = String.UnicodeScalarView()
        while true {
            guard let scalar = peek(), scalar != "\n" else {
                return .failure(.unterminatedString(location))
            }
            if scalar == quote {
                advance()
                return .success(CELToken(kind: .stringLiteral(String(content)), location: location))
            }
            guard scalar == "\\" else {
                content.append(scalar)
                advance()
                continue
            }
            switch scanEscape(inStringStartingAt: location) {
            case .success(let decoded): content.append(decoded)
            case .failure(let error): return .failure(error)
            }
        }
    }

    private mutating func scanEscape(inStringStartingAt stringLocation: CELSourceLocation) -> Result<Unicode.Scalar, CELError> {
        let location = currentLocation
        advance()
        guard let designator = peek() else {
            return .failure(.unterminatedString(stringLocation))
        }
        advance()
        switch designator {
        case "\"", "'", "\\": return .success(designator)
        case "n": return .success("\n")
        case "r": return .success("\r")
        case "t": return .success("\t")
        case "u": return scanUnicodeEscape(at: location)
        default: return .failure(.invalidEscape(location))
        }
    }

    private mutating func scanUnicodeEscape(at location: CELSourceLocation) -> Result<Unicode.Scalar, CELError> {
        var digits = String.UnicodeScalarView()
        for _ in 0..<Self.unicodeEscapeDigitCount {
            guard let scalar = peek(), scalar.properties.isASCIIHexDigit else {
                return .failure(.invalidEscape(location))
            }
            digits.append(scalar)
            advance()
        }
        guard let codePoint = UInt32(String(digits), radix: Self.hexadecimalRadix),
              let decoded = Unicode.Scalar(codePoint) else {
            return .failure(.invalidEscape(location))
        }
        return .success(decoded)
    }

    private mutating func scanOperator(startingWith scalar: Unicode.Scalar) -> CELTokenKind? {
        let next = peek(offsetBy: 1)
        if let kind = Self.twoScalarOperator(scalar, next) {
            advance()
            advance()
            return kind
        }
        guard let kind = Self.oneScalarOperator(scalar) else { return nil }
        advance()
        return kind
    }

    private static func twoScalarOperator(_ first: Unicode.Scalar, _ second: Unicode.Scalar?) -> CELTokenKind? {
        switch (first, second) {
        case ("=", "="): return .equal
        case ("!", "="): return .notEqual
        case ("<", "="): return .lessOrEqual
        case (">", "="): return .greaterOrEqual
        case ("&", "&"): return .and
        case ("|", "|"): return .or
        default: return nil
        }
    }

    private static func oneScalarOperator(_ scalar: Unicode.Scalar) -> CELTokenKind? {
        switch scalar {
        case "<": return .less
        case ">": return .greater
        case "!": return .not
        case "-": return .minus
        case "?": return .question
        case ":": return .colon
        case ".": return .dot
        case ",": return .comma
        case "(": return .leftParen
        case ")": return .rightParen
        case "[": return .leftBracket
        case "]": return .rightBracket
        default: return nil
        }
    }

    private static func isWhitespace(_ scalar: Unicode.Scalar) -> Bool {
        scalar == " " || scalar == "\t" || scalar == "\n" || scalar == "\r"
    }

    private static func isDigit(_ scalar: Unicode.Scalar) -> Bool {
        scalar >= "0" && scalar <= "9"
    }

    private static func isIdentifierStart(_ scalar: Unicode.Scalar) -> Bool {
        scalar == "_" || (scalar.isASCII && scalar.properties.isAlphabetic)
    }

    private static func isIdentifierPart(_ scalar: Unicode.Scalar) -> Bool {
        isIdentifierStart(scalar) || isDigit(scalar)
    }
}
