import Foundation

// JSONSerialization keeps one value per key, so duplicate keys need a scan of the raw text.
// The scan is linear in the text length and uses an explicit stack, so nesting depth costs heap, not call stack.
// It expects text that JSONSerialization accepted; on any other text it stops and returns nil.
enum CELRuleJSONKeyScanner {
    private enum JSONByte {
        static let quote = UInt8(ascii: "\"")
        static let backslash = UInt8(ascii: "\\")
        static let openObject = UInt8(ascii: "{")
        static let closeObject = UInt8(ascii: "}")
        static let openArray = UInt8(ascii: "[")
        static let closeArray = UInt8(ascii: "]")
        static let comma = UInt8(ascii: ",")
        static let unicodeEscape = UInt8(ascii: "u")
    }

    private static let unicodeEscapeDigitCount = 4
    private static let hexadecimalRadix = 16
    private static let highSurrogates: ClosedRange<UInt32> = 0xD800...0xDBFF
    private static let lowSurrogates: ClosedRange<UInt32> = 0xDC00...0xDFFF
    private static let replacementScalar: Unicode.Scalar = "\u{FFFD}"
    private static let singleCharacterEscapes: [UInt8: UInt8] = [
        UInt8(ascii: "\""): UInt8(ascii: "\""),
        UInt8(ascii: "\\"): UInt8(ascii: "\\"),
        UInt8(ascii: "/"): UInt8(ascii: "/"),
        UInt8(ascii: "b"): 0x08,
        UInt8(ascii: "f"): 0x0C,
        UInt8(ascii: "n"): 0x0A,
        UInt8(ascii: "r"): 0x0D,
        UInt8(ascii: "t"): 0x09
    ]

    private enum ObjectPosition {
        case expectingKey
        case afterKey
    }

    private enum Frame {
        case object(currentKey: String, position: ObjectPosition)
        case array(index: Int)
    }

    // JSONSerialization recurses once per nesting level and overflows the stack on deep text,
    // so the codec checks the depth with this loop before it calls JSONSerialization.
    static func offsetExceedingNestingLimit(_ limit: Int, in text: String) -> Int? {
        var depth = 0
        var insideString = false
        var skipNextByte = false
        for (offset, byte) in text.utf8.enumerated() {
            if skipNextByte {
                skipNextByte = false
                continue
            }
            if insideString {
                skipNextByte = byte == JSONByte.backslash
                insideString = byte != JSONByte.quote
                continue
            }
            switch byte {
            case JSONByte.quote:
                insideString = true
            case JSONByte.openObject, JSONByte.openArray:
                depth += 1
                if depth > limit { return offset }
            case JSONByte.closeObject, JSONByte.closeArray:
                depth = max(depth - 1, 0)
            default:
                break
            }
        }
        return nil
    }

    static func offsetOfElement(_ index: Int, inTopLevelArray key: String, in text: String) -> Int? {
        let bytes = Array(text.utf8)
        var stack: [Frame] = []
        var keySets: [Set<[UInt8]>] = []
        var lastElementIndex = -1
        var position = 0
        while position < bytes.count {
            let byte = bytes[position]
            if case .object(key, _)? = stack.first, stack.count == 2, case .array(let elementIndex)? = stack.last,
               elementIndex == index, lastElementIndex < index, startsValue(byte) {
                return position
            }
            if stack.count == 2, case .array(let elementIndex)? = stack.last, startsValue(byte) {
                lastElementIndex = elementIndex
            }
            switch byte {
            case JSONByte.quote:
                guard let string = readString(bytes, openingQuoteAt: position) else { return nil }
                position = string.endPosition
                _ = register(key: string, in: &stack, keySets: &keySets)
            case JSONByte.openObject:
                stack.append(.object(currentKey: "", position: .expectingKey))
                keySets.append([])
            case JSONByte.openArray:
                stack.append(.array(index: 0))
                keySets.append([])
            case JSONByte.closeObject, JSONByte.closeArray:
                guard !stack.isEmpty else { return nil }
                stack.removeLast()
                keySets.removeLast()
            case JSONByte.comma:
                advanceToNextElement(&stack)
            default:
                break
            }
            position += 1
        }
        return nil
    }

    private static func startsValue(_ byte: UInt8) -> Bool {
        switch byte {
        case JSONByte.closeArray, JSONByte.closeObject, JSONByte.comma, 0x20, 0x09, 0x0A, 0x0D:
            return false
        default:
            return true
        }
    }

    static func firstDuplicateKeyPath(in text: String) -> String? {
        let bytes = Array(text.utf8)
        var stack: [Frame] = []
        var keySets: [Set<[UInt8]>] = []
        var position = 0
        while position < bytes.count {
            let byte = bytes[position]
            switch byte {
            case JSONByte.quote:
                guard let string = readString(bytes, openingQuoteAt: position) else { return nil }
                position = string.endPosition
                if let duplicatePath = register(key: string, in: &stack, keySets: &keySets) { return duplicatePath }
            case JSONByte.openObject:
                stack.append(.object(currentKey: "", position: .expectingKey))
                keySets.append([])
            case JSONByte.openArray:
                stack.append(.array(index: 0))
                keySets.append([])
            case JSONByte.closeObject, JSONByte.closeArray:
                guard !stack.isEmpty else { return nil }
                stack.removeLast()
                keySets.removeLast()
            case JSONByte.comma:
                advanceToNextElement(&stack)
            default:
                break
            }
            position += 1
        }
        return nil
    }

    private static func register(key string: ScannedString, in stack: inout [Frame], keySets: inout [Set<[UInt8]>]) -> String? {
        guard case .object(_, .expectingKey)? = stack.last else { return nil }
        let isDuplicate = !keySets[keySets.count - 1].insert(string.bytes).inserted
        stack[stack.count - 1] = .object(currentKey: string.text, position: .afterKey)
        return isDuplicate ? path(of: stack) : nil
    }

    private static func advanceToNextElement(_ stack: inout [Frame]) {
        guard let top = stack.last else { return }
        switch top {
        case .object(let currentKey, _):
            stack[stack.count - 1] = .object(currentKey: currentKey, position: .expectingKey)
        case .array(let index):
            stack[stack.count - 1] = .array(index: index + 1)
        }
    }

    private static func path(of stack: [Frame]) -> String {
        var path = ""
        for frame in stack {
            switch frame {
            case .object(let currentKey, _):
                path += path.isEmpty ? currentKey : ".\(currentKey)"
            case .array(let index):
                path += "[\(index)]"
            }
        }
        return path
    }

    private struct ScannedString {
        let bytes: [UInt8]
        let text: String
        let endPosition: Int
    }

    private static func readString(_ bytes: [UInt8], openingQuoteAt openingQuote: Int) -> ScannedString? {
        var decoded: [UInt8] = []
        var position = openingQuote + 1
        while position < bytes.count {
            let byte = bytes[position]
            if byte == JSONByte.quote {
                return ScannedString(bytes: decoded, text: String(decoding: decoded, as: UTF8.self), endPosition: position)
            }
            guard byte == JSONByte.backslash else {
                decoded.append(byte)
                position += 1
                continue
            }
            guard position + 1 < bytes.count else { return nil }
            let escape = bytes[position + 1]
            if let replacement = singleCharacterEscapes[escape] {
                decoded.append(replacement)
                position += 2
                continue
            }
            guard escape == JSONByte.unicodeEscape, let unicode = readUnicodeEscape(bytes, at: position) else { return nil }
            decoded.append(contentsOf: Array(String(unicode.scalar).utf8))
            position = unicode.nextPosition
        }
        return nil
    }

    private static func readUnicodeEscape(_ bytes: [UInt8], at backslash: Int) -> (scalar: Unicode.Scalar, nextPosition: Int)? {
        guard let first = hexadecimalValue(bytes, at: backslash + 2) else { return nil }
        let afterFirst = backslash + 2 + unicodeEscapeDigitCount
        guard highSurrogates.contains(first) else {
            return (lowSurrogates.contains(first) ? replacementScalar : Unicode.Scalar(first) ?? replacementScalar, afterFirst)
        }
        let followsAsEscape = afterFirst + 1 < bytes.count && bytes[afterFirst] == JSONByte.backslash && bytes[afterFirst + 1] == JSONByte.unicodeEscape
        guard followsAsEscape, let second = hexadecimalValue(bytes, at: afterFirst + 2), lowSurrogates.contains(second) else {
            return (replacementScalar, afterFirst)
        }
        let combined = 0x10000 + ((first - highSurrogates.lowerBound) << 10) + (second - lowSurrogates.lowerBound)
        return (Unicode.Scalar(combined) ?? replacementScalar, afterFirst + 2 + unicodeEscapeDigitCount)
    }

    private static func hexadecimalValue(_ bytes: [UInt8], at start: Int) -> UInt32? {
        let end = start + unicodeEscapeDigitCount
        guard end <= bytes.count else { return nil }
        return UInt32(String(decoding: bytes[start..<end], as: UTF8.self), radix: hexadecimalRadix)
    }
}
