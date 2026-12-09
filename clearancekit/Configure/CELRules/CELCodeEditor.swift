//
//  CELCodeEditor.swift
//  clearancekit
//

import SwiftUI
import AppKit

enum CELCodeEditorLanguage: Equatable {
    case cel
    case json

    var lineBreakRule: TextLineBreakRule {
        switch self {
        case .cel: return .cel
        case .json: return .json
        }
    }
}

// SwiftUI's TextEditor applies the system smart quote setting, which turns the
// single quotes of CEL strings into curly quotes. NSTextView lets the editor
// turn every text substitution off.
struct CELCodeEditor: NSViewRepresentable {
    @Binding var text: String
    let language: CELCodeEditorLanguage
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

        let ruler = LineNumberRulerView(textView: textView, scrollView: scrollView, lineBreakRule: language.lineBreakRule)
        scrollView.verticalRulerView = ruler
        scrollView.hasVerticalRuler = true
        scrollView.rulersVisible = true

        context.coordinator.language = language
        context.coordinator.errorMark = errorMark
        context.coordinator.attachHighlighter(to: textView, in: scrollView)
        context.coordinator.applyAttributesIfNeeded(to: textView)
        ruler.errorLine = errorMark?.line
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        context.coordinator.text = $text
        context.coordinator.language = language
        context.coordinator.errorMark = errorMark
        guard let textView = scrollView.documentView as? NSTextView else { return }
        context.coordinator.replaceText(of: textView, with: text)
        context.coordinator.applyAttributesIfNeeded(to: textView)
        (scrollView.verticalRulerView as? LineNumberRulerView)?.errorLine = errorMark?.line
    }

    static let editorFont = NSFont.monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)

    final class Coordinator: NSObject, NSTextViewDelegate {
        var text: Binding<String>
        var language: CELCodeEditorLanguage = .json
        var errorMark: CELCodeEditorErrorMark?
        private var appliedState: AppliedState?
        private var highlighter: CELCodeEditorHighlighter?
        private var textChangeSource: TextChangeSource = .user

        private enum TextChangeSource {
            case user
            case binding
        }

        private struct AppliedState: Equatable {
            let text: String
            let language: CELCodeEditorLanguage
            let errorMark: CELCodeEditorErrorMark?
        }

        init(text: Binding<String>) {
            self.text = text
        }

        func textDidChange(_ notification: Notification) {
            guard let textView = notification.object as? NSTextView else { return }
            writeUserChange(of: textView)
            applyAttributesIfNeeded(to: textView)
        }

        private func writeUserChange(of textView: NSTextView) {
            switch textChangeSource {
            case .user: text.wrappedValue = textView.string
            case .binding: return
            }
        }

        // A plain `textView.string = replacement` registers no undo action and
        // leaves the earlier undo actions, whose ranges point into the old
        // text, on the window undo manager; undo then raises NSRangeException.
        // This replacement registers its own undo action, so undo after
        // "Move to CEL editors" gives the text before the move back.
        func replaceText(of textView: NSTextView, with replacement: String) {
            guard textView.string != replacement else { return }
            let fullRange = NSRange(location: 0, length: (textView.string as NSString).length)
            textChangeSource = .binding
            defer { textChangeSource = .user }
            let accepted = textView.shouldChangeText(in: fullRange, replacementString: replacement)
            precondition(accepted, "the code editor text view is always editable")
            textView.replaceCharacters(in: fullRange, with: replacement)
            textView.didChangeText()
        }

        func attachHighlighter(to textView: NSTextView, in scrollView: NSScrollView) {
            highlighter = CELCodeEditorHighlighter(textView: textView, scrollView: scrollView)
        }

        func applyAttributesIfNeeded(to textView: NSTextView) {
            guard !textView.hasMarkedText() else { return }
            guard let highlighter else { fatalError("makeNSView attaches the highlighter before the first attribute pass") }
            let state = AppliedState(text: textView.string, language: language, errorMark: errorMark)
            guard state != appliedState else { return }
            appliedState = state
            highlighter.show(spans: highlightSpans(of: state.text), errorRange: errorMark?.range)
        }

        private func highlightSpans(of text: String) -> [CELHighlightSpan] {
            switch language {
            case .json: return []
            case .cel: return CELHighlightClassifier.spans(of: text)
            }
        }
    }
}
