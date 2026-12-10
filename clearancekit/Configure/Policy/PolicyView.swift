//
//  PolicyView.swift
//  clearancekit
//

import SwiftUI
import AppKit
import UniformTypeIdentifiers

struct PolicyView: View {
    @EnvironmentObject private var policyStore: PolicyStore
    @EnvironmentObject private var celRuleStore: CELRuleStore
    @EnvironmentObject private var xpcClient: XPCClient
    @EnvironmentObject private var protectionStore: AppProtectionStore
    @State private var editorSession: CELRuleEditorSession? = nil
    @State private var isAddingFormRule = false
    @State private var readOnlyRule: ReadOnlyRuleItem? = nil
    @State private var importPreview: ImportPreviewItem? = nil
    @State private var isExporting = false
    @State private var importError: String? = nil
    @State private var encodeFailureMessage: String? = nil
    @State private var formWriteError: Error? = nil
    @State private var listWriteError: Error? = nil
    @StateObject private var saveGate = WriteInProgressGate()

    private var listContent: CELRuleListContent {
        CELRuleListContent(
            builtinRules: policyStore.builtinRules,
            userRules: policyStore.userRules,
            managedRules: policyStore.managedRules,
            compileFailures: policyStore.compileFailures,
            engineMode: CELEngineMode(celEngineDecides: xpcClient.celEngineDecides),
            presetRules: builtInPresets.flatMap(\.rules)
        )
    }

    private var isRuleListReceived: Bool {
        xpcClient.celRuleListAvailability == .received
    }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            deprecatedFAAPolicyKeyNotice
            availabilityContent
        }
        .navigationTitle("Policy")
        .sheet(item: $editorSession) { session in
            CELRuleEditorSheet(session: session) {
                editorSession = nil
            }
        }
        .sheet(isPresented: $isAddingFormRule) {
            RuleEditView(isSaving: saveGate.isWriting) { definition in
                saveFormRule(definition)
            } onCancel: {
                isAddingFormRule = false
            }
            .celRuleWriteFailureAlert($formWriteError)
        }
        .sheet(item: $readOnlyRule) { item in
            ReadOnlyRuleJSONView(definition: item.definition) {
                readOnlyRule = nil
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
        .sheet(isPresented: $isExporting) {
            PolicyExportView(rules: policyStore.userRules) {
                isExporting = false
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
        .alert("Cannot Edit Rule", isPresented: Binding(
            get: { encodeFailureMessage != nil },
            set: { if !$0 { encodeFailureMessage = nil } }
        )) {
            Button("OK") { encodeFailureMessage = nil }
        } message: {
            Text(encodeFailureMessage ?? "")
        }
        .celRuleWriteFailureAlert($listWriteError)
    }

    // MARK: - Toolbar

    private var toolbar: some View {
        HStack {
            if isRuleListReceived && !xpcClient.celEngineDecides {
                Label("The CEL engine is off, so CEL rules are not enforced.", systemImage: "pause.circle")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("Export Rules…") { isExporting = true }
                .disabled(!isRuleListReceived || policyStore.userRules.isEmpty)
            Button("Import Rules…") { openImportPanel() }
                .disabled(!isRuleListReceived)
            Button("New Rule from Form") { isAddingFormRule = true }
                .disabled(!isRuleListReceived)
            Button("New Rule") { beginNewRule() }
                .disabled(!isRuleListReceived)
        }
        .padding()
        .background(Color(NSColor.windowBackgroundColor))
    }

    @ViewBuilder
    private var deprecatedFAAPolicyKeyNotice: some View {
        if isRuleListReceived && policyStore.usesDeprecatedFAAPolicyKey {
            Label("The FAAPolicy managed preference key is deprecated and will be removed in a later version. Move these rules to the CELRules key.", systemImage: "exclamationmark.triangle")
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            Divider()
        }
    }

    // MARK: - List

    @ViewBuilder
    private var availabilityContent: some View {
        switch xpcClient.celRuleListAvailability {
        case .awaitingFirstState:
            centredMessage {
                ProgressView()
                Text("Loading rules from the system extension…")
                    .foregroundStyle(.secondary)
            }
        case .serviceBuildNotConfirmed:
            centredMessage {
                Text("Needs the same opfilter build")
                    .font(.headline)
                Text("Rules are available when the system extension is the same version as this app. Update or reactivate the system extension.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        case .received:
            ruleList
        }
    }

    private func centredMessage<Content: View>(@ViewBuilder _ message: () -> Content) -> some View {
        VStack(spacing: 8) {
            Spacer()
            message()
            Spacer()
        }
        .frame(maxWidth: .infinity)
        .padding()
    }

    @ViewBuilder
    private var ruleList: some View {
        let content = listContent
        if content.entries.isEmpty && content.otherCompileFailures.isEmpty {
            centredMessage {
                Text("No rules configured")
                    .foregroundStyle(.secondary)
            }
        } else {
            List {
                ruleSection("Built-in Rules", entries: content.entries.filter { $0.source == .builtin })
                ruleSection("Managed Profile Rules", entries: content.entries.filter { $0.source == .mdm })
                ruleSection("User Rules", entries: content.entries.filter { $0.source == .user })
                if !content.otherCompileFailures.isEmpty {
                    Section("Compile Failures") {
                        ForEach(Array(content.otherCompileFailures.enumerated()), id: \.offset) { _, failure in
                            CELCompileFailureRow(failure: failure)
                                .padding(.vertical, 4)
                        }
                    }
                }
            }
            .listStyle(.inset)
        }
    }

    @ViewBuilder
    private func ruleSection(_ title: String, entries: [CELRuleListEntry]) -> some View {
        if !entries.isEmpty {
            Section(title) {
                ForEach(entries) { entry in
                    RuleRow(entry: entry, appSource: appSource(for: entry.definition.id)) {
                        beginEditing(entry.definition)
                    } onDelete: {
                        remove(entry.definition)
                    } onView: {
                        readOnlyRule = ReadOnlyRuleItem(definition: entry.definition)
                    }
                    .padding(.vertical, 4)
                }
            }
        }
    }

    private func appSource(for ruleID: UUID) -> RuleAppSource? {
        let allProtections = protectionStore.protections + protectionStore.managedProtections
        if let protection = allProtections.first(where: { $0.ruleIDs.contains(ruleID) }) {
            return RuleAppSource(name: protection.appName, icon: protection.icon)
        }
        if let preset = builtInPresets.first(where: { $0.rules.contains { $0.id == ruleID } }) {
            return RuleAppSource(name: preset.appName, icon: preset.icon)
        }
        return nil
    }

    // MARK: - Actions

    private func beginNewRule() {
        openEditor(for: CELRuleTemplate.newRuleDefinition(id: UUID()), target: .newRule)
    }

    private func beginEditing(_ definition: CELRuleDefinition) {
        openEditor(for: definition, target: .existingRule(definition.id))
    }

    private func openEditor(for definition: CELRuleDefinition, target: CELRuleEditTarget) {
        switch CELRuleEditorSession.opening(definition, as: target) {
        case .success(let session):
            editorSession = session
        case .failure(let error):
            encodeFailureMessage = CELRuleJSONErrorText.encodeFailureMessage(for: error)
        }
    }

    private func saveFormRule(_ definition: CELRuleDefinition) {
        Task {
            await saveGate.run {
                do {
                    try await celRuleStore.save(definition, mode: .add)
                    isAddingFormRule = false
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { formWriteError = error }
                }
            }
        }
    }

    private func remove(_ definition: CELRuleDefinition) {
        Task {
            await saveGate.run {
                do {
                    try await celRuleStore.remove(definition)
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { listWriteError = error }
                }
            }
        }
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
}

// MARK: - Sheet items

private struct ReadOnlyRuleItem: Identifiable {
    let id = UUID()
    let definition: CELRuleDefinition
}

private struct ImportPreviewItem: Identifiable {
    let id = UUID()
    let rules: [CELRuleDefinition]
}

// MARK: - RuleRow

private struct RuleAppSource {
    let name: String
    let icon: NSImage
}

private struct RuleRow: View {
    let entry: CELRuleListEntry
    let appSource: RuleAppSource?
    let onEdit: () -> Void
    let onDelete: () -> Void
    let onView: () -> Void

    private var sourceTag: String? {
        switch entry.source {
        case .builtin: return "built-in"
        case .mdm: return "managed"
        case .user: return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(entry.definition.title)
                    .fontWeight(.semibold)
                CELEnforcementBadgeView(badge: entry.badge)
                if let sourceTag {
                    TagBadge(sourceTag)
                }
                if let driftLabel = entry.presetCopyState.label {
                    Text(driftLabel)
                        .font(.caption2)
                        .foregroundStyle(.blue)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Color.blue.opacity(0.15))
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
                Spacer()
                if let appSource {
                    HStack(spacing: 4) {
                        Image(nsImage: appSource.icon)
                            .resizable()
                            .frame(width: 16, height: 16)
                        Text(appSource.name)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                actions
            }
            Text(entry.definition.appliesPath)
                .font(.system(.callout, design: .monospaced))
            if !entry.definition.mitreTechniqueIDs.isEmpty {
                Text(entry.definition.mitreTechniqueIDs.map { MITRETechniqueLine.label(for: $0) }.joined(separator: ", "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            managedRuleRisk
            if let errorText = entry.compileErrorText {
                Label(errorText, systemImage: "xmark.octagon.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
        }
    }

    @ViewBuilder
    private var actions: some View {
        switch entry.source {
        case .user:
            EditDeleteButtons(onEdit: onEdit, onDelete: onDelete)
        case .builtin, .mdm:
            Button("View as JSON", action: onView)
                .buttonStyle(.borderless)
                .font(.caption)
        }
    }

    @ViewBuilder
    private var managedRuleRisk: some View {
        switch entry.source {
        case .mdm:
            let risk = allowRisk(for: entry.definition)
            if risk != .noKnownRisk {
                AllowRiskBadge(risk: risk)
            }
        case .builtin, .user:
            EmptyView()
        }
    }
}

private struct CELEnforcementBadgeView: View {
    let badge: CELRuleEnforcementBadge

    private var colour: Color {
        switch badge {
        case .enforced: return .green
        case .deniesAllAccess: return .red
        case .notEnforced: return .orange
        }
    }

    var body: some View {
        Text(badge.label)
            .font(.caption2)
            .foregroundStyle(colour)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(colour.opacity(0.15))
            .clipShape(RoundedRectangle(cornerRadius: 3))
    }
}

// MARK: - CELCompileFailureRow

private struct CELCompileFailureRow: View {
    let failure: CELRuleCompileFailure

    private var enforcementText: String {
        switch failure.enforcement {
        case .deniesAllAccess: return "Denies all access to this path."
        case .notEnforced: return "Not enforced."
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(failure.title)
                .fontWeight(.semibold)
            Text(failure.appliesPath)
                .font(.system(.callout, design: .monospaced))
            Label("\(failure.errorText) \(enforcementText)", systemImage: "xmark.octagon.fill")
                .font(.caption)
                .foregroundStyle(.red)
                .textSelection(.enabled)
        }
    }
}
