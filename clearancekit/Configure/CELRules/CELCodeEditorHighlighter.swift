//
//  CELCodeEditorHighlighter.swift
//  clearancekit
//

import AppKit

/// Shows the highlight colours and the error underline of a code editor as
/// layout manager temporary attributes on the visible text. Temporary
/// attributes do not change the text storage, so they do not invalidate the
/// layout and do not add undo actions. A full-text pass on the text storage
/// took about 35 ms for each key press on a 64 KiB text; see the "As built"
/// section of docs/superpowers/specs/2026-12-09-cel-rule-editor-design.md.
final class CELCodeEditorHighlighter {
    private enum Layout {
        static let visibleMarginCharacters = 1_024
    }

    private static let temporaryAttributeKeys: [NSAttributedString.Key] = [.foregroundColor, .underlineStyle, .underlineColor]

    private let textView: NSTextView
    private let textStorage: NSTextStorage
    private let layoutManager: NSLayoutManager
    private let textContainer: NSTextContainer
    private var spans: [CELHighlightSpan] = []
    private var errorRange: NSRange?
    private var observers: [NSObjectProtocol] = []

    init(textView: NSTextView, scrollView: NSScrollView) {
        guard let textStorage = textView.textStorage,
              let layoutManager = textView.layoutManager,
              let textContainer = textView.textContainer else {
            fatalError("CELCodeEditorHighlighter needs a TextKit 1 text view")
        }
        self.textView = textView
        self.textStorage = textStorage
        self.layoutManager = layoutManager
        self.textContainer = textContainer
        observeVisibleRangeChanges(of: scrollView)
    }

    deinit {
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    func show(spans: [CELHighlightSpan], errorRange: NSRange?) {
        self.spans = spans
        self.errorRange = errorRange
        showVisibleAttributes()
    }

    func showVisibleAttributes() {
        guard !textView.hasMarkedText() else { return }
        let visibleRange = visibleCharacterRange()
        for key in Self.temporaryAttributeKeys {
            layoutManager.removeTemporaryAttribute(key, forCharacterRange: visibleRange)
        }
        for span in CELHighlightClassifier.spans(spans, intersecting: visibleRange) {
            layoutManager.addTemporaryAttribute(.foregroundColor, value: Self.color(for: span.highlightClass), forCharacterRange: NSIntersectionRange(span.range, visibleRange))
        }
        showErrorUnderline(in: visibleRange)
    }

    private func showErrorUnderline(in visibleRange: NSRange) {
        guard let errorRange else { return }
        let visibleErrorRange = NSIntersectionRange(errorRange, visibleRange)
        guard visibleErrorRange.length > 0 else { return }
        layoutManager.addTemporaryAttributes([
            .underlineStyle: NSUnderlineStyle.single.rawValue,
            .underlineColor: NSColor.systemRed
        ], forCharacterRange: visibleErrorRange)
    }

    private func visibleCharacterRange() -> NSRange {
        let glyphRange = layoutManager.glyphRange(forBoundingRect: textView.visibleRect, in: textContainer)
        let characterRange = layoutManager.characterRange(forGlyphRange: glyphRange, actualGlyphRange: nil)
        let start = max(0, characterRange.location - Layout.visibleMarginCharacters)
        let end = min(textStorage.length, NSMaxRange(characterRange) + Layout.visibleMarginCharacters)
        return NSRange(location: start, length: end - start)
    }

    private func observeVisibleRangeChanges(of scrollView: NSScrollView) {
        let center = NotificationCenter.default
        let clipView = scrollView.contentView
        clipView.postsBoundsChangedNotifications = true
        clipView.postsFrameChangedNotifications = true
        let showVisible: @Sendable (Notification) -> Void = { [weak self] _ in
            MainActor.assumeIsolated { self?.showVisibleAttributes() }
        }
        observers.append(center.addObserver(forName: NSView.boundsDidChangeNotification, object: clipView, queue: .main, using: showVisible))
        observers.append(center.addObserver(forName: NSView.frameDidChangeNotification, object: clipView, queue: .main, using: showVisible))
    }

    private static func color(for highlightClass: CELHighlightClass) -> NSColor {
        switch highlightClass {
        case .variable: return .systemTeal
        case .constant: return .systemOrange
        case .field: return .systemBlue
        case .function: return .systemIndigo
        case .keyword: return .systemPurple
        case .string: return .systemGreen
        case .number: return .systemOrange
        case .operatorSymbol: return .secondaryLabelColor
        case .identifier: return .labelColor
        }
    }
}
