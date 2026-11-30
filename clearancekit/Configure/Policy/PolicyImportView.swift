//
//  PolicyImportView.swift
//  clearancekit
//

import SwiftUI

struct PolicyImportView: View {
    let rules: [FAARule]
    @State private var isImporting = false
    @State private var importError: String?
    @StateObject private var riskGate = AllowRiskGate()
    let onImport: ([FAARule]) async throws -> Void
    let onDismiss: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            rulesPreviewList
            if let error = importError {
                Text(error)
                    .foregroundStyle(.red)
                    .font(.caption)
                    .padding(.horizontal)
                    .padding(.bottom, 8)
            }
            Divider()
            footer
        }
        .frame(width: 520, height: 460)
        .allowRiskConfirmation(riskGate)
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Import Policy Rules")
                .font(.headline)
            Text("The following \(rules.count) rule\(rules.count == 1 ? "" : "s") will be added to your policy. Authentication is required to confirm.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
    }

    private var rulesPreviewList: some View {
        List {
            ForEach(rules) { rule in
                VStack(alignment: .leading, spacing: 8) {
                    Text(rule.protectedPathPrefix)
                        .font(.system(.body, design: .monospaced))
                        .fontWeight(.semibold)
                    CriterionGroup("Allowed signatures", rule.allowedSignatures.map(\.description))
                    CriterionGroup("Allowed process paths", rule.allowedProcessPaths)
                    CriterionGroup("Allowed ancestor signatures", rule.allowedAncestorSignatures.map(\.description))
                    CriterionGroup("Allowed ancestor paths", rule.allowedAncestorProcessPaths)
                }
                .padding(.vertical, 4)
            }
        }
        .listStyle(.inset)
    }

    private var footer: some View {
        HStack {
            Button("Cancel", action: onDismiss)
                .keyboardShortcut(.cancelAction)
            Spacer()
            if isImporting {
                ProgressView()
                    .controlSize(.small)
            }
            Button("Import") {
                riskGate.submit(RiskReviewItem.items(for: rules)) {
                    Task { await performImport() }
                }
            }
                .buttonStyle(.borderedProminent)
                .disabled(isImporting || rules.isEmpty)
        }
        .padding()
    }

    private func performImport() async {
        isImporting = true
        defer { isImporting = false }
        do {
            try await onImport(rules)
        } catch {
            importError = "Import failed: \(error.localizedDescription)"
        }
    }
}
