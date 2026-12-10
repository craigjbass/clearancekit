//
//  CELRulesView.swift
//  clearancekit
//

import SwiftUI
import AppKit

struct CELRulesView: View {
    @EnvironmentObject private var xpcClient: XPCClient
    @EnvironmentObject private var celRuleStore: CELRuleStore
    @State private var editorSession: CELRuleEditorSession? = nil
    @State private var encodeFailureMessage: String? = nil
    @State private var editorWriteError: Error? = nil
    @State private var listWriteError: Error? = nil
    @StateObject private var saveGate = WriteInProgressGate()

    private var listContent: CELRuleListContent {
        CELRuleListContent(
            userRules: xpcClient.userCELRules,
            managedRules: xpcClient.managedCELRules,
            compileFailures: xpcClient.celRuleCompileFailures,
            engineMode: CELEngineMode(celEngineDecides: xpcClient.celEngineDecides)
        )
    }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            deprecatedFAAPolicyKeyNotice
            availabilityContent
        }
        .sheet(item: $editorSession) { session in
            CELRuleJSONEditorView(session: session, isSaving: saveGate.isWriting) { definition in
                save(definition, mode: session.target.saveMode)
            } onCancel: {
                editorSession = nil
            }
            .celRuleWriteFailureAlert($editorWriteError)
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

    private var toolbar: some View {
        HStack {
            if xpcClient.celRuleListAvailability == .received && !xpcClient.celEngineDecides {
                Label("The CEL engine is off, so CEL rules are not enforced.", systemImage: "pause.circle")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button("New Rule") {
                beginNewRule()
            }
            .disabled(xpcClient.celRuleListAvailability != .received)
        }
        .padding()
        .background(Color(NSColor.windowBackgroundColor))
    }

    @ViewBuilder
    private var deprecatedFAAPolicyKeyNotice: some View {
        if xpcClient.celRuleListAvailability == .received && xpcClient.usesDeprecatedFAAPolicyKey {
            Label("The FAAPolicy managed preference key is deprecated and will be removed in a later version. Move these rules to the CELRules key.", systemImage: "exclamationmark.triangle")
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding()
            Divider()
        }
    }

    @ViewBuilder
    private var availabilityContent: some View {
        switch xpcClient.celRuleListAvailability {
        case .awaitingFirstState:
            centredMessage {
                ProgressView()
                Text("Loading CEL rules from the system extension…")
                    .foregroundStyle(.secondary)
            }
        case .serviceBuildNotConfirmed:
            centredMessage {
                Text("Needs the same opfilter build")
                    .font(.headline)
                Text("CEL rules are available when the system extension is the same version as this app. Update or reactivate the system extension.")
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
                Text("No CEL rules")
                    .foregroundStyle(.secondary)
            }
        } else {
            List {
                if !content.entries.isEmpty {
                    Section("CEL Rules") {
                        ForEach(content.entries) { entry in
                            CELRuleRow(entry: entry) {
                                beginEditing(entry.definition)
                            } onDelete: {
                                remove(entry.definition)
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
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

    private func beginNewRule() {
        openEditor(for: CELRuleTemplate.newRuleDefinition(id: UUID()), target: .newRule)
    }

    private func beginEditing(_ definition: CELRuleDefinition) {
        openEditor(for: definition, target: .existingRule(definition.id))
    }

    private func openEditor(for definition: CELRuleDefinition, target: CELRuleEditTarget) {
        switch CELRuleEditorDocument.split(definition) {
        case .success(let document):
            editorSession = CELRuleEditorSession(target: target, document: document)
        case .failure(let error):
            encodeFailureMessage = CELRuleJSONErrorText.encodeFailureMessage(for: error)
        }
    }

    private func save(_ definition: CELRuleDefinition, mode: CELRuleSaveMode) {
        Task {
            await saveGate.run {
                do {
                    try await celRuleStore.save(definition, mode: mode)
                    editorSession = nil
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { editorWriteError = error }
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
}

private extension View {
    func celRuleWriteFailureAlert(_ failure: Binding<Error?>) -> some View {
        alert(CELRuleSaveFailure.alertTitle(for: failure.wrappedValue), isPresented: Binding(
            get: { failure.wrappedValue != nil },
            set: { if !$0 { failure.wrappedValue = nil } }
        )) {
            Button("OK") { failure.wrappedValue = nil }
        } message: {
            if let shownFailure = failure.wrappedValue {
                Text(shownFailure.localizedDescription)
            }
        }
    }
}

// MARK: - CELRuleRow

private struct CELRuleRow: View {
    let entry: CELRuleListEntry
    let onEdit: () -> Void
    let onDelete: () -> Void

    private var isEditable: Bool { entry.source == .user }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(entry.definition.title)
                    .fontWeight(.semibold)
                CELEnforcementBadgeView(badge: entry.badge)
                if entry.source == .mdm {
                    TagBadge("managed")
                }
                Spacer()
                if isEditable {
                    EditDeleteButtons(onEdit: onEdit, onDelete: onDelete)
                }
            }
            Text(entry.definition.appliesPath)
                .font(.system(.callout, design: .monospaced))
            if !entry.definition.mitreTechniqueIDs.isEmpty {
                Text(entry.definition.mitreTechniqueIDs.map { MITRETechniqueLine.label(for: $0) }.joined(separator: ", "))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let errorText = entry.compileErrorText {
                Label(errorText, systemImage: "xmark.octagon.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }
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
