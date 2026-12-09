//
//  LineNumberRulerView.swift
//  clearancekit
//

import AppKit

final class LineNumberRulerView: NSRulerView {
    private enum Layout {
        static let digitCapacity = 5
        static let horizontalPadding: CGFloat = 6
    }

    var errorLine: Int? {
        didSet { needsDisplay = true }
    }

    private let numberFont = NSFont.monospacedDigitSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
    private let lineBreakRule: TextLineBreakRule
    private var observers: [NSObjectProtocol] = []

    init(textView: NSTextView, scrollView: NSScrollView, lineBreakRule: TextLineBreakRule) {
        self.lineBreakRule = lineBreakRule
        super.init(scrollView: scrollView, orientation: .verticalRuler)
        clientView = textView
        // A view does not clip to its bounds on macOS 14 and later, and AppKit
        // gives the ruler a dirty rect as large as the window. Without the clip,
        // the background fill paints over the editor text and the ruler edge
        // line runs from the top to the bottom of the window.
        clipsToBounds = true
        ruleThickness = Self.thickness(font: numberFont)
        observeChanges(of: textView, in: scrollView)
    }

    required init(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    deinit {
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    private static func thickness(font: NSFont) -> CGFloat {
        let digits = String(repeating: "8", count: Layout.digitCapacity)
        let width = (digits as NSString).size(withAttributes: [.font: font]).width
        return ceil(width) + Layout.horizontalPadding * 2
    }

    private func observeChanges(of textView: NSTextView, in scrollView: NSScrollView) {
        let center = NotificationCenter.default
        let clipView = scrollView.contentView
        clipView.postsBoundsChangedNotifications = true
        let redraw: @Sendable (Notification) -> Void = { [weak self] _ in
            MainActor.assumeIsolated { self?.needsDisplay = true }
        }
        observers.append(center.addObserver(forName: NSView.boundsDidChangeNotification, object: clipView, queue: .main, using: redraw))
        observers.append(center.addObserver(forName: NSText.didChangeNotification, object: textView, queue: .main, using: redraw))
    }

    override func drawHashMarksAndLabels(in rect: NSRect) {
        guard let textView = clientView as? NSTextView,
              let layoutManager = textView.layoutManager,
              let textContainer = textView.textContainer else { return }

        NSColor.windowBackgroundColor.setFill()
        rect.fill()

        let text = textView.string as NSString
        let visibleRect = textView.visibleRect
        let visibleGlyphRange = layoutManager.glyphRange(forBoundingRect: visibleRect, in: textContainer)
        let firstVisibleCharacter = layoutManager.characterRange(forGlyphRange: visibleGlyphRange, actualGlyphRange: nil).location
        let firstCharacter = text.lineRange(for: NSRange(location: firstVisibleCharacter, length: 0)).location
        let firstGlyph = layoutManager.glyphIndexForCharacter(at: firstCharacter)
        let glyphRange = NSRange(location: firstGlyph, length: NSMaxRange(visibleGlyphRange) - firstGlyph)
        var counter = LineNumberCounter(text: text, lineBreakRule: lineBreakRule)

        layoutManager.enumerateLineFragments(forGlyphRange: glyphRange) { fragmentRect, _, _, fragmentGlyphRange, _ in
            let characterIndex = layoutManager.characterIndexForGlyph(at: fragmentGlyphRange.location)
            guard self.lineBreakRule.startsLine(at: characterIndex, in: text) else { return }
            self.drawNumber(counter.lineNumber(at: characterIndex), fragmentRect: fragmentRect, textView: textView)
        }

        let extraLineFragmentRect = layoutManager.extraLineFragmentRect
        guard extraLineFragmentRect.height > 0 else { return }
        drawNumber(counter.lineNumber(at: text.length), fragmentRect: extraLineFragmentRect, textView: textView)
    }

    /// Counts the line breaks before each line start once, in ascending order
    /// of line start, so one redraw reads the text before the visible lines once.
    private struct LineNumberCounter {
        let text: NSString
        let lineBreakRule: TextLineBreakRule
        private var countedLength = 0
        private var lineBreaksBefore = 0

        init(text: NSString, lineBreakRule: TextLineBreakRule) {
            self.text = text
            self.lineBreakRule = lineBreakRule
        }

        mutating func lineNumber(at lineStart: Int) -> Int {
            let uncounted = NSRange(location: countedLength, length: lineStart - countedLength)
            lineBreaksBefore += lineBreakRule.lineBreakCount(in: text, range: uncounted)
            countedLength = lineStart
            return lineBreaksBefore + 1
        }
    }

    private func drawNumber(_ lineNumber: Int, fragmentRect: NSRect, textView: NSTextView) {
        let isErrorLine = lineNumber == errorLine
        let attributes: [NSAttributedString.Key: Any] = [
            .font: numberFont,
            .foregroundColor: isErrorLine ? NSColor.systemRed : NSColor.secondaryLabelColor
        ]
        let label = "\(lineNumber)" as NSString
        let size = label.size(withAttributes: attributes)
        let fragmentInTextView = fragmentRect.offsetBy(dx: 0, dy: textView.textContainerOrigin.y)
        let fragmentInRuler = convert(fragmentInTextView, from: textView)
        let origin = NSPoint(
            x: ruleThickness - Layout.horizontalPadding - size.width,
            y: fragmentInRuler.minY + (fragmentInRuler.height - size.height) / 2
        )
        label.draw(at: origin, withAttributes: attributes)
    }
}
