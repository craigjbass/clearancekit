//
//  CELCodeEditor.swift
//  clearancekit
//

import SwiftUI
import AppKit

enum CELCodeEditorHighlighting {
    case cel
    case none
}

struct CELCodeEditorErrorMark: Equatable {
    let range: NSRange
    let line: Int
}

struct CELCodeEditor: NSViewRepresentable {
    @Binding var text: String
    let highlighting: CELCodeEditorHighlighting
    let errorMark: CELCodeEditorErrorMark?

    func makeCoordinator() -> Coordinator {
        Coordinator(text: $text)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSTextView.scrollableTextView()
        guard let textView = scrollView.documentView as? NSTextView else { return scrollView }
        textView.font = Self.editorFont
        textView.isRichText = false
        textView.allowsUndo = true
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.isAutomaticDashSubstitutionEnabled = false
        textView.isAutomaticTextReplacementEnabled = false
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.isAutomaticLinkDetectionEnabled = false
        textView.smartInsertDeleteEnabled = false
        textView.isContinuousSpellCheckingEnabled = false
        textView.string = text
        textView.delegate = context.coordinator

        // The line number ruler needs the TextKit 1 layout manager; reading it switches the text view to TextKit 1.
        _ = textView.layoutManager

        let ruler = LineNumberRulerView(textView: textView, scrollView: scrollView)
        scrollView.verticalRulerView = ruler
        scrollView.hasVerticalRuler = true
        scrollView.rulersVisible = true

        context.coordinator.highlighting = highlighting
        context.coordinator.errorMark = errorMark
        context.coordinator.applyAttributes(to: textView)
        ruler.errorLine = errorMark?.line
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        context.coordinator.text = $text
        context.coordinator.highlighting = highlighting
        context.coordinator.errorMark = errorMark
        guard let textView = scrollView.documentView as? NSTextView else { return }
        if textView.string != text {
            textView.string = text
        }
        context.coordinator.applyAttributes(to: textView)
        (scrollView.verticalRulerView as? LineNumberRulerView)?.errorLine = errorMark?.line
    }

    static let editorFont = NSFont.monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)

    final class Coordinator: NSObject, NSTextViewDelegate {
        var text: Binding<String>
        var highlighting: CELCodeEditorHighlighting = .none
        var errorMark: CELCodeEditorErrorMark?

        init(text: Binding<String>) {
            self.text = text
        }

        func textDidChange(_ notification: Notification) {
            guard let textView = notification.object as? NSTextView else { return }
            text.wrappedValue = textView.string
            applyAttributes(to: textView)
        }

        func applyAttributes(to textView: NSTextView) {
            guard let textStorage = textView.textStorage else { return }
            let fullRange = NSRange(location: 0, length: textStorage.length)
            textStorage.beginEditing()
            textStorage.addAttributes([.foregroundColor: NSColor.labelColor, .font: CELCodeEditor.editorFont], range: fullRange)
            textStorage.removeAttribute(.underlineStyle, range: fullRange)
            textStorage.removeAttribute(.underlineColor, range: fullRange)
            applyHighlightSpans(to: textStorage)
            applyErrorUnderline(to: textStorage, fullRange: fullRange)
            textStorage.endEditing()
        }

        private func applyHighlightSpans(to textStorage: NSTextStorage) {
            switch highlighting {
            case .none:
                return
            case .cel:
                for span in CELHighlightClassifier.spans(of: textStorage.string) {
                    textStorage.addAttribute(.foregroundColor, value: Self.color(for: span.highlightClass), range: span.range)
                }
            }
        }

        private func applyErrorUnderline(to textStorage: NSTextStorage, fullRange: NSRange) {
            guard let errorMark else { return }
            let clamped = NSIntersectionRange(errorMark.range, fullRange)
            guard clamped.length > 0 else { return }
            textStorage.addAttributes([
                .underlineStyle: NSUnderlineStyle.single.rawValue,
                .underlineColor: NSColor.systemRed
            ], range: clamped)
        }

        private static func color(for highlightClass: CELHighlightClass) -> NSColor {
            switch highlightClass {
            case .variable: return .systemTeal
            case .constant: return .systemOrange
            case .field: return .systemBlue
            case .function: return .systemIndigo
            case .keyword: return .systemPurple
            case .string: return .systemRed
            case .number: return .systemOrange
            case .operatorSymbol: return .secondaryLabelColor
            case .identifier: return .labelColor
            }
        }
    }
}
