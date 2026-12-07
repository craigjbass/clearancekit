//
//  PolicyView.swift
//  clearancekit
//

import SwiftUI
import AppKit
import UniformTypeIdentifiers

private enum PolicyListKind: String, CaseIterable, Identifiable {
    case pathRules = "Rules"
    case celRules = "CEL Rules"

    var id: Self { self }
}

struct PolicyView: View {
    @EnvironmentObject private var policyStore: PolicyStore
    @EnvironmentObject private var xpcClient: XPCClient
    @EnvironmentObject private var protectionStore: AppProtectionStore
    @State private var editingRule: FAARule? = nil
    @State private var isAddingRule = false
    @State private var isExporting = false
    @State private var importPreview: ImportPreviewItem? = nil
    @State private var importError: String? = nil
    @State private var authError: Error? = nil
    @StateObject private var saveGate = WriteInProgressGate()
    @State private var isShowingRuleNotFound = false
    @State private var listKind = PolicyListKind.pathRules
    @State private var jsonRule: FAARule? = nil

    var body: some View {
        VStack(spacing: 0) {
            Picker("Rule list", selection: $listKind) {
                ForEach(PolicyListKind.allCases) { kind in
                    Text(kind.rawValue).tag(kind)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding([.horizontal, .top])
            switch listKind {
            case .pathRules:
                toolbar
                Divider()
                ruleList
            case .celRules:
                CELRulesView()
            }
        }
        .navigationTitle("Policy")
        .sheet(item: $jsonRule) { rule in
            FAARuleJSONView(rule: rule) {
                jsonRule = nil
            }
        }
        .sheet(item: $editingRule) { rule in
            RuleEditView(editing: rule, isSaving: saveGate.isWriting) { updated in
                Task {
                    await saveGate.run {
                        do {
                            switch try await policyStore.update(updated) {
                            case .updated:
                                break
                            case .ruleNotFound:
                                isShowingRuleNotFound = true
                            }
                            editingRule = nil
                        } catch {
                            if !BiometricAuth.isUserCancellation(error) { authError = error }
                        }
                    }
                }
            } onCancel: {
                editingRule = nil
            }
        }
        .sheet(isPresented: $isAddingRule) {
            RuleEditView(isSaving: saveGate.isWriting) { rule in
                Task {
                    await saveGate.run {
                        do {
                            try await policyStore.add(rule)
                            isAddingRule = false
                        } catch {
                            if !BiometricAuth.isUserCancellation(error) { authError = error }
                        }
                    }
                }
            } onCancel: {
                isAddingRule = false
            }
        }
        .sheet(isPresented: $isExporting) {
            PolicyExportView(rules: policyStore.userRules) {
                isExporting = false
            }
        }
        .sheet(item: $importPreview) { preview in
            PolicyImportView(rules: preview.rules) { rules in
                try await policyStore.addAll(rules, reason: "Import policy rules")
                importPreview = nil
            } onDismiss: {
                importPreview = nil
            }
        }
        .alert("Import Failed", isPresented: Binding(
            get: { importError != nil },
            set: { if !$0 { importError = nil } }
        )) {
            Button("OK") { importError = nil }
        } message: {
            Text(importError ?? "")
        }
        .alert("Rule Not Found", isPresented: $isShowingRuleNotFound) {
            Button("OK") { isShowingRuleNotFound = false }
        } message: {
            Text("This rule was removed before your change was saved, so nothing was changed.")
        }
        .alert(PolicyServiceError.alertTitle(for: authError), isPresented: Binding(
            get: { authError != nil },
            set: { if !$0 { authError = nil } }
        )) {
            Button("OK") { authError = nil }
        } message: {
            if let error = authError {
                Text(error.localizedDescription)
            }
        }
    }

    private var toolbar: some View {
        HStack {
            Button("Import Rules…") { openImportPanel() }
            Spacer()
            Button("Export Rules…") { isExporting = true }
                .disabled(policyStore.userRules.isEmpty)
            Button("Add Rule") { isAddingRule = true }
        }
        .padding()
        .background(Color(NSColor.windowBackgroundColor))
    }

    private func openImportPanel() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.title = "Import Policy Rules"
        panel.message = "Select a clearancekit policy export file."

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let data = try Data(contentsOf: url)
            let document = try PolicyExportDocument.decode(from: data)
            guard !document.rules.isEmpty else {
                importError = "The selected file contains no rules."
                return
            }
            importPreview = ImportPreviewItem(rules: document.rules)
        } catch {
            importError = "Could not read the selected file: \(error.localizedDescription)"
        }
    }

    private func source(for rule: FAARule) -> (name: String, icon: NSImage)? {
        let allProtections = protectionStore.protections + protectionStore.managedProtections
        if let protection = allProtections.first(where: { $0.ruleIDs.contains(rule.id) }) {
            return (protection.appName, protection.icon)
        }
        if let preset = builtInPresets.first(where: { $0.rules.contains { $0.id == rule.id } }) {
            return (preset.appName, preset.icon)
        }
        return nil
    }

    private var userRulesAvailability: ServiceListAvailability {
        ServiceListAvailability(isConnected: xpcClient.isConnected, pushState: policyStore.userRulesPushState)
    }

    @ViewBuilder
    private var ruleList: some View {
        if policyStore.baselineRules.isEmpty && policyStore.userRules.isEmpty {
            VStack {
                Spacer()
                Text("No rules configured")
                    .foregroundStyle(.secondary)
                Spacer()
            }
        } else {
            List {
                if !policyStore.baselineRules.isEmpty {
                    Section("Baseline Rules") {
                        ForEach(policyStore.baselineRules) { rule in
                            RuleRow(rule: rule, source: nil, isEditable: false) { } onDelete: { } onViewJSON: {
                                jsonRule = rule
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                if !policyStore.managedRules.isEmpty {
                    Section("Managed Profile Rules") {
                        ForEach(policyStore.managedRules) { rule in
                            VStack(alignment: .leading, spacing: 4) {
                                RuleRow(rule: rule, source: source(for: rule), isEditable: false) { } onDelete: { } onViewJSON: {
                                    jsonRule = rule
                                }
                                let risk = allowRisk(for: rule)
                                if risk != .noKnownRisk {
                                    AllowRiskBadge(risk: risk)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                switch userRulesAvailability {
                case .notConnected:
                    Section("User Rules") {
                        Text("ClearanceKit is not connected to its system extension, so it cannot show your rules.")
                            .foregroundStyle(.secondary)
                    }
                case .loading:
                    Section("User Rules") {
                        ProgressView()
                    }
                case .available:
                    if !policyStore.userRules.isEmpty {
                        Section("User Rules") {
                            ForEach(policyStore.userRules) { rule in
                                RuleRow(rule: rule, source: source(for: rule), isEditable: true) {
                                    editingRule = rule
                                } onDelete: {
                                    Task {
                                        await saveGate.run {
                                            do {
                                                try await policyStore.remove(rule)
                                            } catch {
                                                if !BiometricAuth.isUserCancellation(error) { authError = error }
                                            }
                                        }
                                    }
                                } onViewJSON: {
                                    jsonRule = rule
                                }
                                .padding(.vertical, 4)
                            }
                        }
                    }
                }
            }
            .listStyle(.inset)
        }
    }
}

// MARK: - ImportPreviewItem

private struct ImportPreviewItem: Identifiable {
    let id = UUID()
    let rules: [FAARule]
}

// MARK: - RuleRow

private struct RuleRow: View {
    let rule: FAARule
    let source: (name: String, icon: NSImage)?
    let isEditable: Bool
    let onEdit: () -> Void
    let onDelete: () -> Void
    let onViewJSON: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(rule.protectedPathPrefix)
                    .font(.system(.body, design: .monospaced))
                    .fontWeight(.semibold)
                if !isEditable {
                    TagBadge("baseline")
                }
                Spacer()
                if let source {
                    HStack(spacing: 4) {
                        Image(nsImage: source.icon)
                            .resizable()
                            .frame(width: 16, height: 16)
                        Text(source.name)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Button("View as JSON", action: onViewJSON)
                    .buttonStyle(.borderless)
                    .font(.caption)
                if isEditable {
                    EditDeleteButtons(onEdit: onEdit, onDelete: onDelete)
                }
            }

            RuleCriteriaList(rule: rule)
        }
    }
}
