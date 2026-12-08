//
//  CELRuleJSONEditorView.swift
//  clearancekit
//

import SwiftUI
import AppKit

struct CELRuleJSONEditorView: View {
    let mode: CELRuleSaveMode
    let isSaving: Bool
    let onSave: (CELRuleDefinition) -> Void
    let onCancel: () -> Void

    @State private var editorState: CELRuleJSONEditorState
    @StateObject private var riskGate = AllowRiskGate()

    init(session: CELRuleEditorSession, isSaving: Bool, onSave: @escaping (CELRuleDefinition) -> Void, onCancel: @escaping () -> Void) {
        self.mode = session.target.saveMode
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
        self._editorState = State(initialValue: CELRuleJSONEditorState(text: session.initialText, target: session.target))
    }

    private var title: String {
        switch mode {
        case .add: return "New CEL Rule"
        case .update: return "Edit CEL Rule"
        }
    }

    private var textBinding: Binding<String> {
        Binding(
            get: { editorState.text },
            set: { editorState.replaceText($0) }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title)
                .font(.headline)
                .padding()
            Divider()
            PlainTextEditor(text: textBinding)
                .padding(8)
            Divider()
            checkStatus
                .padding(.horizontal)
                .padding(.vertical, 8)
            Divider()
            HStack {
                Button("Cancel", action: onCancel)
                Spacer()
                Button("Check") { editorState.check() }
                Button("Save") {
                    guard let definition = editorState.definitionToSave else { return }
                    riskGate.submit(RiskReviewItem.items(for: [definition])) {
                        onSave(definition)
                    }
                }
                .disabled(editorState.definitionToSave == nil || isSaving)
                .buttonStyle(.borderedProminent)
            }
            .padding()
            .allowRiskConfirmation(riskGate)
        }
        .frame(width: 640, height: 560)
    }

    @ViewBuilder
    private var cacheabilityNote: some View {
        switch editorState.cacheabilityHint {
        case .notCacheableForSomeProcesses:
            Label(
                "This rule checks the responsible process or process ancestors. For processes that reach those checks, ClearanceKit checks every file access instead of letting macOS remember the answer.",
                systemImage: "info.circle"
            )
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        case .alwaysCacheable, nil:
            EmptyView()
        }
    }

    @ViewBuilder
    private var checkStatus: some View {
        switch editorState.checkState {
        case .notChecked:
            Label("Check the rule before you save it.", systemImage: "info.circle")
                .foregroundStyle(.secondary)
        case .passed:
            VStack(alignment: .leading, spacing: 4) {
                Label("The rule is valid.", systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.green)
                cacheabilityNote
            }
        case .failed(let message):
            Label {
                Text(message)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "xmark.octagon.fill")
            }
            .foregroundStyle(.red)
        }
    }
}

// SwiftUI's TextEditor applies the system smart quote setting, which turns the
// single quotes of CEL strings into curly quotes. NSTextView lets the editor
// turn every text substitution off.
private struct PlainTextEditor: NSViewRepresentable {
    @Binding var text: String

    func makeCoordinator() -> Coordinator {
        Coordinator(text: $text)
    }

    func makeNSView(context: Context) -> NSScrollView {
        let scrollView = NSTextView.scrollableTextView()
        guard let textView = scrollView.documentView as? NSTextView else { return scrollView }
        textView.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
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
        return scrollView
    }

    func updateNSView(_ scrollView: NSScrollView, context: Context) {
        context.coordinator.text = $text
        guard let textView = scrollView.documentView as? NSTextView, textView.string != text else { return }
        textView.string = text
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var text: Binding<String>

        init(text: Binding<String>) {
            self.text = text
        }

        func textDidChange(_ notification: Notification) {
            guard let textView = notification.object as? NSTextView else { return }
            text.wrappedValue = textView.string
        }
    }
}
