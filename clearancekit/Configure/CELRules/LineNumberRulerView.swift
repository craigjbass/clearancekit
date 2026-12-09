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
    private var observers: [NSObjectProtocol] = []

    init(textView: NSTextView, scrollView: NSScrollView) {
        super.init(scrollView: scrollView, orientation: .verticalRuler)
        clientView = textView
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
        var lineNumber = lineNumberOfParagraph(startingAt: firstCharacter, in: text)

        layoutManager.enumerateLineFragments(forGlyphRange: glyphRange) { fragmentRect, _, _, fragmentGlyphRange, _ in
            let characterIndex = layoutManager.characterIndexForGlyph(at: fragmentGlyphRange.location)
            if self.startsParagraph(at: characterIndex, in: text) {
                self.drawNumber(lineNumber, fragmentRect: fragmentRect, textView: textView)
                lineNumber += 1
            }
        }

        let extraLineFragmentRect = layoutManager.extraLineFragmentRect
        guard extraLineFragmentRect.height > 0 else { return }
        drawNumber(lineNumber, fragmentRect: extraLineFragmentRect, textView: textView)
    }

    private func startsParagraph(at characterIndex: Int, in text: NSString) -> Bool {
        characterIndex == 0 || text.character(at: characterIndex - 1) == 0x0A
    }

    private func lineNumberOfParagraph(startingAt characterIndex: Int, in text: NSString) -> Int {
        var lineNumber = 1
        var searchRange = NSRange(location: 0, length: min(characterIndex, text.length))
        while true {
            let newline = text.range(of: "\n", options: [], range: searchRange)
            guard newline.location != NSNotFound else { return lineNumber }
            lineNumber += 1
            let next = newline.location + 1
            searchRange = NSRange(location: next, length: max(0, min(characterIndex, text.length) - next))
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
