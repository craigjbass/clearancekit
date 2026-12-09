struct CELHighlightToken: Equatable, Sendable {
    let kind: CELTokenKind
    let startOffset: Int
    let endOffset: Int
}

struct CELHighlightScan: Equatable, Sendable {
    let tokens: [CELHighlightToken]
    let errorLocation: CELSourceLocation?
}
