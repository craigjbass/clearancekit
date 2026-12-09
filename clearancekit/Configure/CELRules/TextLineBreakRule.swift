//
//  TextLineBreakRule.swift
//  clearancekit
//

import Foundation

/// The characters that start a new line in the line numbers of an editor.
/// The rule matches the line numbers in the error positions of the text:
/// JSON positions count every character that `Character.isNewline` accepts,
/// with CR LF as one line break; CEL source locations count line feeds only.
enum TextLineBreakRule {
    case json
    case cel

    private static let lineFeed: unichar = 0x0A
    private static let carriageReturn: unichar = 0x0D
    private static let jsonLineBreaks = CharacterSet(charactersIn: "\n\u{0B}\u{0C}\r\u{85}\u{2028}\u{2029}")
    private static let celLineBreaks = CharacterSet(charactersIn: "\n")

    private var lineBreaks: CharacterSet {
        switch self {
        case .json: return Self.jsonLineBreaks
        case .cel: return Self.celLineBreaks
        }
    }

    func lineBreakCount(in text: NSString, range: NSRange) -> Int {
        var count = 0
        var searchRange = range
        while true {
            let found = text.rangeOfCharacter(from: lineBreaks, options: [], range: searchRange)
            guard found.location != NSNotFound else { return count }
            if !isCarriageReturnBeforeLineFeed(at: found.location, in: text) {
                count += 1
            }
            let next = NSMaxRange(found)
            searchRange = NSRange(location: next, length: NSMaxRange(range) - next)
        }
    }

    func startsLine(at characterIndex: Int, in text: NSString) -> Bool {
        guard characterIndex > 0 else { return true }
        let previousIndex = characterIndex - 1
        guard lineBreaks.contains(unicodeScalarAt: previousIndex, in: text) else { return false }
        return !isCarriageReturnBeforeLineFeed(at: previousIndex, in: text)
    }

    private func isCarriageReturnBeforeLineFeed(at characterIndex: Int, in text: NSString) -> Bool {
        let nextIndex = characterIndex + 1
        guard nextIndex < text.length else { return false }
        return text.character(at: characterIndex) == Self.carriageReturn && text.character(at: nextIndex) == Self.lineFeed
    }
}

private extension CharacterSet {
    func contains(unicodeScalarAt characterIndex: Int, in text: NSString) -> Bool {
        guard let scalar = Unicode.Scalar(text.character(at: characterIndex)) else { return false }
        return contains(scalar)
    }
}
