//
//  TextPositionMapping.swift
//  clearancekit
//

import Foundation

/// Converts CEL scalar offsets and JSON line and column positions to the
/// UTF-16 ranges that NSTextView uses. A position past the end of the text
/// gives a zero length range at the end.
enum TextPositionMapping {
    static func utf16Range(ofScalarOffset offset: Int, in text: String) -> NSRange {
        var location = 0
        var scalarIndex = 0
        for scalar in text.unicodeScalars {
            let length = scalar.utf16.count
            if scalarIndex == offset { return NSRange(location: location, length: length) }
            location += length
            scalarIndex += 1
        }
        return NSRange(location: location, length: 0)
    }

    static func utf16Offset(ofScalarOffset offset: Int, in text: String) -> Int {
        utf16Range(ofScalarOffset: offset, in: text).location
    }

    static func utf16Range(line: Int, characterColumn: Int, in text: String) -> NSRange {
        var location = 0
        var currentLine = 1
        var currentColumn = 1
        for character in text {
            let length = character.utf16.count
            if currentLine == line && currentColumn == characterColumn {
                return NSRange(location: location, length: length)
            }
            location += length
            if character.isNewline {
                currentLine += 1
                currentColumn = 1
            } else {
                currentColumn += 1
            }
        }
        return NSRange(location: location, length: 0)
    }
}
