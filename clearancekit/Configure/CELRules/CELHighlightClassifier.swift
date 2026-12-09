//
//  CELHighlightClassifier.swift
//  clearancekit
//

import Foundation

enum CELHighlightClass: Equatable {
    case variable
    case constant
    case field
    case function
    case keyword
    case string
    case number
    case operatorSymbol
    case identifier
}

struct CELHighlightSpan: Equatable {
    let range: NSRange
    let highlightClass: CELHighlightClass
}

enum CELHighlightClassifier {
    static func spans(of source: String) -> [CELHighlightSpan] {
        let tokens = CELLexer.highlightTokens(of: source).tokens
        let boundaries = tokens.flatMap { [$0.startOffset, $0.endOffset] }
        let utf16Boundaries = TextPositionMapping.utf16Offsets(ofSortedScalarOffsets: boundaries, in: source)
        return tokens.indices.compactMap { position in
            guard let highlightClass = highlightClass(ofTokenAt: position, in: tokens) else { return nil }
            let start = utf16Boundaries[position * 2]
            let end = utf16Boundaries[position * 2 + 1]
            return CELHighlightSpan(range: NSRange(location: start, length: end - start), highlightClass: highlightClass)
        }
    }

    private static func highlightClass(ofTokenAt position: Int, in tokens: [CELHighlightToken]) -> CELHighlightClass? {
        switch tokens[position].kind {
        case .identifier(let name):
            return identifierClass(named: name, at: position, in: tokens)
        case .stringLiteral:
            return .string
        case .intLiteral:
            return .number
        case .trueLiteral, .falseLiteral, .nullLiteral, .inKeyword:
            return .keyword
        case .end:
            return nil
        default:
            return .operatorSymbol
        }
    }

    private static func identifierClass(named name: String, at position: Int, in tokens: [CELHighlightToken]) -> CELHighlightClass {
        let environment = CELEnvironment.faaRule
        if position + 1 < tokens.count, tokens[position + 1].kind == .leftParen { return .function }
        if position > 0, tokens[position - 1].kind == .dot { return .field }
        if environment.variables[name] != nil { return .variable }
        if environment.constants[name] != nil { return .constant }
        return .identifier
    }
}
