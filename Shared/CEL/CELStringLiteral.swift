enum CELStringLiteral {
    private static let quote: Unicode.Scalar = "\""
    private static let backslash: Unicode.Scalar = "\\"
    private static let firstPrintableScalar: UInt32 = 0x20
    private static let deleteScalar: UInt32 = 0x7F
    private static let unicodeEscapeDigitCount = 4
    private static let hexadecimalRadix = 16

    static func quoted(_ text: String) -> String {
        let escaped = text.unicodeScalars.map(escape).joined()
        return "\"\(escaped)\""
    }

    private static func escape(_ scalar: Unicode.Scalar) -> String {
        switch scalar {
        case quote: return "\\\""
        case backslash: return "\\\\"
        case "\n": return "\\n"
        case "\r": return "\\r"
        case "\t": return "\\t"
        default: return isControl(scalar) ? unicodeEscape(scalar) : String(scalar)
        }
    }

    private static func isControl(_ scalar: Unicode.Scalar) -> Bool {
        scalar.value < firstPrintableScalar || scalar.value == deleteScalar
    }

    private static func unicodeEscape(_ scalar: Unicode.Scalar) -> String {
        let digits = String(scalar.value, radix: hexadecimalRadix, uppercase: true)
        let padding = String(repeating: "0", count: max(0, unicodeEscapeDigitCount - digits.count))
        return "\\u\(padding)\(digits)"
    }
}
