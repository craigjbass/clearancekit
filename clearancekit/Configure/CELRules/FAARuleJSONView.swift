//
//  FAARuleJSONView.swift
//  clearancekit
//

import SwiftUI

struct FAARuleJSONView: View {
    let rule: FAARule
    let onDone: () -> Void

    private var encodedRule: Result<String, CELRuleJSONError> {
        CELRuleJSONCodec.encode(TranslatedRuleDisplay.definition(for: rule))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Rule as JSON")
                    .font(.headline)
                Text(rule.protectedPathPrefix)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .padding()
            Divider()
            content
            if let note = TranslatedRuleDisplay.legacyNote(for: rule) {
                Divider()
                Label(LocalizedStringKey(note), systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.orange)
                    .padding()
            }
            Divider()
            HStack {
                Text("Read only. This rule is shown in the CEL rule format.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Done", action: onDone)
                    .keyboardShortcut(.defaultAction)
            }
            .padding()
        }
        .frame(width: 640, height: 520)
    }

    @ViewBuilder
    private var content: some View {
        switch encodedRule {
        case .success(let text):
            ScrollView([.vertical, .horizontal]) {
                Text(text)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
        case .failure(let error):
            VStack {
                Spacer()
                Label(CELRuleJSONErrorText.encodeFailureMessage(for: error), systemImage: "xmark.octagon.fill")
                    .foregroundStyle(.red)
                    .padding()
                Spacer()
            }
            .frame(maxWidth: .infinity)
        }
    }
}
