//
//  ReadOnlyRuleJSONView.swift
//  clearancekit
//

import SwiftUI

struct ReadOnlyRuleJSONView: View {
    let definition: CELRuleDefinition
    let onDone: () -> Void

    private var encodedRule: Result<String, CELRuleJSONError> {
        CELRuleJSONCodec.encode(definition)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Rule as JSON")
                    .font(.headline)
                Text(definition.title)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .padding()
            Divider()
            content
            if let note = TranslatedRuleDisplay.legacyNote(for: definition) {
                Divider()
                Label(LocalizedStringKey(note), systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(.orange)
                    .padding()
            }
            Divider()
            HStack {
                Text("Read only. Built-in and managed rules cannot be changed.")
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
