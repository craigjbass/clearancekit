//
//  PresetsView.swift
//  clearancekit
//

import SwiftUI
import UniformTypeIdentifiers

struct PresetsView: View {
    @EnvironmentObject private var policyStore: PolicyStore
    @EnvironmentObject private var protectionStore: AppProtectionStore
    @State private var errorMessage: String?
    @State private var isUpdatingAll = false
    @State private var showAppPicker = false

    private var installedPresets: [AppPreset] {
        builtInPresets.filter(\.isInstalled)
    }

    private var appPresets: [AppPreset] {
        installedPresets.filter { $0.appBundlePath != nil }
    }

    private var systemPresets: [AppPreset] {
        installedPresets.filter { $0.appBundlePath == nil }
    }

    private var driftedPresets: [AppPreset] {
        installedPresets.filter { $0.hasDrifted(in: policyStore.userRules) }
    }

    var body: some View {
        List {
            Section("App Tamper Protection") {
                BundleProtectionToggleRow()
                    .padding(.vertical, 6)
            }
            switch policyStore.ruleListAvailability {
            case .received:
                protectionSections
            case .unavailable(let reason):
                Section("Protections") {
                    CELRuleListUnavailableView(reason: reason)
                }
            }
        }
        .listStyle(.inset)
        .navigationTitle("App Protections")
        .toolbar {
            if policyStore.ruleListAvailability == .received && !driftedPresets.isEmpty {
                ToolbarItem {
                    Button {
                        updateAll()
                    } label: {
                        Text("Update All")
                    }
                    .disabled(isUpdatingAll)
                }
            }
        }
        .onDrop(of: [.fileURL], isTargeted: nil, perform: handleDrop)
        .alert("Error", isPresented: Binding(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK") { errorMessage = nil }
        } message: {
            Text(errorMessage ?? "")
        }
    }

    @ViewBuilder
    private var protectionSections: some View {
        Section("Custom") {
            ForEach(protectionStore.protections) { protection in
                CustomProtectionRow(protection: protection)
                    .padding(.vertical, 6)
            }
            addApplicationButton
        }
        if !protectionStore.managedProtections.isEmpty {
            Section("Managed") {
                ForEach(protectionStore.managedProtections) { protection in
                    ManagedProtectionRow(protection: protection)
                        .padding(.vertical, 6)
                }
            }
        }
        Section("Built-in") {
            ForEach(appPresets) { preset in
                PresetRow(preset: preset, userRules: policyStore.userRules)
                    .padding(.vertical, 6)
            }
        }
        if !systemPresets.isEmpty {
            Section("System Hardening") {
                ForEach(systemPresets) { preset in
                    PresetRow(preset: preset, userRules: policyStore.userRules)
                        .padding(.vertical, 6)
                }
            }
        }
    }

    private func updateAll() {
        isUpdatingAll = true
        Task {
            defer { isUpdatingAll = false }
            do {
                let allRules = driftedPresets.flatMap(\.rules)
                try await policyStore.updateAll(allRules, reason: "Update all app protections to latest definitions")
            } catch {
                if !BiometricAuth.isUserCancellation(error) { errorMessage = error.localizedDescription }
            }
        }
    }

    private var addApplicationButton: some View {
        Button {
            showAppPicker = true
        } label: {
            HStack {
                Label("Add Application…", systemImage: "plus.app")
                Spacer()
                Text("or drag from Finder")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
            }
        }
        .buttonStyle(.borderless)
        .sheet(isPresented: $showAppPicker) {
            AppPickerView { url in
                showAppPicker = false
                addProtection(from: url)
            } onCancel: {
                showAppPicker = false
            }
        }
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first else { return false }
        provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
            guard let data = item as? Data,
                  let url = URL(dataRepresentation: data, relativeTo: nil),
                  url.pathExtension == "app" else { return }
            Task { @MainActor in
                addProtection(from: url)
            }
        }
        return true
    }

    private func addProtection(from url: URL) {
        Task {
            do {
                try await protectionStore.add(from: url)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}

// MARK: - BundleProtectionToggleRow

private struct BundleProtectionToggleRow: View {
    @EnvironmentObject private var xpcClient: XPCClient
    @State private var isToggling = false
    @State private var authError: Error? = nil

    private let description = "Blocks other software from modifying the apps installed on your Mac. Only each app's own signed updater, Apple's installer services, and updaters you've explicitly trusted may overwrite an app's files. Turning this off lets any process write to any application bundle."

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "shield.lefthalf.filled")
                .resizable()
                .aspectRatio(contentMode: .fit)
                .frame(width: 28, height: 28)
                .foregroundStyle(.tint)

            VStack(alignment: .leading, spacing: 4) {
                Text("Protect Installed Applications")
                    .font(.headline)
                Text(description)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer()

            Toggle("", isOn: Binding(
                get: { xpcClient.bundleProtectionEnabled },
                set: { newValue in toggle(on: newValue) }
            ))
            .labelsHidden()
            .disabled(isToggling)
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

    private func toggle(on: Bool) {
        guard !isToggling else { return }
        isToggling = true
        Task {
            defer { isToggling = false }
            do {
                let reason = on
                    ? "Turn on App Tamper Protection"
                    : "Turn off App Tamper Protection"
                try await BiometricAuth.authenticate(reason: reason)
                try await xpcClient.setBundleProtectionEnabled(on)
            } catch {
                if !BiometricAuth.isUserCancellation(error) { authError = error }
            }
        }
    }
}

// MARK: - DiscoverySessionRow

struct DiscoverySessionRow: View {
    @EnvironmentObject private var protectionStore: AppProtectionStore
    @ObservedObject var session: DiscoverySession
    @State private var isFinalizing = false
    @State private var finalizeError: Error? = nil
    @State private var showFettle = false
    @State private var fettleDraft: ProtectionDraft?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(nsImage: NSWorkspace.shared.icon(forFile: session.appInfo.appPath))
                    .resizable()
                    .frame(width: 32, height: 32)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(session.appInfo.appName)
                            .font(.headline)
                        timerBadge
                    }
                    Text("No sandbox or app group containers found — monitoring file access")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") {
                    protectionStore.cancelDiscovery()
                }
                .buttonStyle(.borderless)
                .foregroundStyle(.secondary)
            }

            if !session.isComplete {
                Text("Close and reopen \(session.appInfo.appName) to capture the folder paths it accesses.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if session.capturedPaths.isEmpty {
                if session.isComplete {
                    Text("No paths captured. The app may not have accessed any files during the session.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            } else {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(session.capturedPaths, id: \.self) { path in
                        Text(path)
                            .font(.system(.caption, design: .monospaced))
                    }
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 6))

                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Signing: \(session.appInfo.signingID)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("Team: \(session.appInfo.teamID.isEmpty ? "Apple" : session.appInfo.teamID)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Review…") {
                        fettleDraft = session.buildDraft()
                        showFettle = true
                    }
                    .disabled(isFinalizing)
                }
            }
        }
        .padding(.vertical, 6)
        .writeFailureAlert($finalizeError)
        .sheet(isPresented: $showFettle) {
            if let draft = fettleDraft {
                ProtectionFettleView(initialDraft: draft, saveLabel: "Create Protection") { finalDraft in
                    guard !isFinalizing else { return }
                    showFettle = false
                    isFinalizing = true
                    Task {
                        defer { isFinalizing = false }
                        do {
                            try await protectionStore.finalizeDiscovery(finalDraft, for: session)
                        } catch {
                            if !BiometricAuth.isUserCancellation(error) { finalizeError = error }
                        }
                    }
                } onCancel: {
                    showFettle = false
                }
            }
        }
    }

    @ViewBuilder
    private var timerBadge: some View {
        if session.isComplete {
            Text("complete")
                .font(.caption2)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.secondary.opacity(0.15))
                .clipShape(RoundedRectangle(cornerRadius: 3))
        } else {
            Text("\(Int(session.timeRemaining))s")
                .font(.caption2)
                .foregroundStyle(.orange)
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.orange.opacity(0.15))
                .clipShape(RoundedRectangle(cornerRadius: 3))
                .monospacedDigit()
        }
    }
}

// MARK: - CustomProtectionRow

private struct CustomProtectionRow: View {
    @EnvironmentObject private var policyStore: PolicyStore
    @EnvironmentObject private var protectionStore: AppProtectionStore
    let protection: AppProtection
    @State private var isToggling = false
    @State private var isUpdating = false
    @State private var fettleDrafts: FettleDrafts? = nil
    @State private var editorSession: CELRuleEditorSession? = nil
    @State private var encodeFailureMessage: String? = nil
    @State private var authError: Error? = nil
    @State private var isConfirmingTurnOff = false

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(nsImage: protection.icon)
                .resizable()
                .frame(width: 32, height: 32)

            VStack(alignment: .leading, spacing: 4) {
                Text(protection.appName)
                    .font(.headline)
                Text(protectionSummary)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                beginEditing()
            } label: {
                Image(systemName: "pencil")
            }
            .buttonStyle(.borderless)

            Button {
                Task {
                    do {
                        try await protectionStore.remove(protection)
                    } catch {
                        if !BiometricAuth.isUserCancellation(error) { authError = error }
                    }
                }
            } label: {
                Image(systemName: "trash")
                    .foregroundColor(.red)
            }
            .buttonStyle(.borderless)

            Toggle("", isOn: Binding(
                get: { protection.isEnabled },
                set: { newValue in toggle(on: newValue) }
            ))
            .labelsHidden()
            .disabled(isToggling)
        }
        .sheet(item: $editorSession) { session in
            CELRuleEditorSheet(session: session) {
                editorSession = nil
            }
        }
        .confirmationDialog(
            "This protection was changed after it was turned on. Turning it off removes those changes.",
            isPresented: $isConfirmingTurnOff
        ) {
            Button("Turn Off", role: .destructive) { turnOff() }
            Button("Cancel", role: .cancel) {}
        }
        .alert("Cannot Edit Rule", isPresented: Binding(
            get: { encodeFailureMessage != nil },
            set: { if !$0 { encodeFailureMessage = nil } }
        )) {
            Button("OK") { encodeFailureMessage = nil }
        } message: {
            Text(encodeFailureMessage ?? "")
        }
        .sheet(item: $fettleDrafts) { drafts in
            ProtectionFettleView(initialDraft: draft(from: drafts.rules), saveLabel: "Save") { updatedDraft in
                fettleDrafts = nil
                isUpdating = true
                Task {
                    defer { isUpdating = false }
                    do {
                        try await protectionStore.update(protection, from: updatedDraft)
                    } catch {
                        if !BiometricAuth.isUserCancellation(error) { authError = error }
                    }
                }
            } onCancel: {
                fettleDrafts = nil
            }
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

    private var protectionSummary: String {
        let count = protection.ruleIDs.count
        return count == 1 ? "1 protected path" : "\(count) protected paths"
    }

    // The wizard edits the stored drafts. A rule that the user changed in the
    // CEL editor opens in the CEL editor, because the wizard cannot show it.
    private func beginEditing() {
        switch protection.editSource(in: policyStore.userRules) {
        case .wizard(let drafts):
            fettleDrafts = FettleDrafts(rules: drafts)
        case .celEditor(let definition):
            switch CELRuleEditorSession.opening(definition, as: .existingRule(definition.id)) {
            case .success(let session):
                editorSession = session
            case .failure(let error):
                encodeFailureMessage = CELRuleJSONErrorText.encodeFailureMessage(for: error)
            }
        }
    }

    private func draft(from rules: [FAARule]) -> ProtectionDraft {
        let info = AppBundleInfo(
            appName: protection.appName,
            bundleID: protection.bundleID,
            appPath: protection.appBundlePath,
            teamID: "",
            signingID: "",
            appGroups: [],
            isSandboxed: false
        )
        return ProtectionDraft.from(rules: rules, appInfo: info)
    }

    private func toggle(on: Bool) {
        guard on else {
            requestTurnOff()
            return
        }
        run { try await protectionStore.enable(protection) }
    }

    private func requestTurnOff() {
        switch protection.turnOff(in: policyStore.userRules) {
        case .withoutConfirmation:
            turnOff()
        case .afterConfirmingEditorChangesAreRemoved:
            isConfirmingTurnOff = true
        }
    }

    private func turnOff() {
        run { try await protectionStore.disable(protection) }
    }

    private func run(_ change: @escaping () async throws -> Void) {
        guard !isToggling else { return }
        isToggling = true
        Task {
            defer { isToggling = false }
            do {
                try await change()
            } catch {
                if !BiometricAuth.isUserCancellation(error) { authError = error }
            }
        }
    }
}

// MARK: - ManagedProtectionRow

private struct ManagedProtectionRow: View {
    let protection: AppProtection

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(nsImage: protection.icon)
                .resizable()
                .frame(width: 32, height: 32)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(protection.appName)
                        .font(.headline)
                    managedBadge
                }
                Text(protectionSummary)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            Spacer()
        }
    }

    private var protectionSummary: String {
        let count = protection.ruleIDs.count
        return "\(count) protected \(count == 1 ? "path" : "paths")"
    }

    private var managedBadge: some View {
        Text("managed")
            .font(.caption2)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(Color.secondary.opacity(0.15))
            .clipShape(RoundedRectangle(cornerRadius: 3))
    }
}

// MARK: - PresetRow

private struct PresetRow: View {
    @EnvironmentObject private var policyStore: PolicyStore
    let preset: AppPreset
    let userRules: [CELRuleDefinition]

    @State private var isToggling = false
    @State private var isUpdating = false
    @State private var authError: Error? = nil

    private var enabledState: AppPreset.EnabledState {
        preset.enabledState(in: userRules)
    }

    private var isEnabled: Bool {
        enabledState == .enabled
    }

    private var hasDrifted: Bool {
        preset.hasDrifted(in: userRules)
    }

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(nsImage: preset.icon)
                .resizable()
                .frame(width: 32, height: 32)

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(preset.appName)
                        .font(.headline)
                    if enabledState == .partiallyEnabled {
                        badge("partially enabled", color: .orange)
                    }
                    if hasDrifted {
                        badge(PresetCopyState.outOfDateOrEditedLabel, color: .blue)
                    }
                    if preset.isExperimental {
                        badge("experimental", color: .purple)
                    }
                }
                Text(preset.description)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Spacer()

            if hasDrifted {
                Button("Update") { update() }
                    .buttonStyle(.borderless)
                    .disabled(isUpdating)
            }

            Toggle("", isOn: Binding(
                get: { isEnabled },
                set: { newValue in toggle(on: newValue) }
            ))
            .labelsHidden()
            .disabled(isToggling)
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

    private func badge(_ label: String, color: Color) -> some View {
        Text(label)
            .font(.caption2)
            .foregroundStyle(color)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(color.opacity(0.15))
            .clipShape(RoundedRectangle(cornerRadius: 3))
    }

    private func toggle(on: Bool) {
        guard !isToggling else { return }
        isToggling = true
        Task {
            defer { isToggling = false }
            do {
                if on {
                    try await policyStore.addAll(preset.rules, reason: "Enable \(preset.appName) data protection")
                } else {
                    try await policyStore.removeAll(ruleIDs: preset.rules.map(\.id), reason: "Disable \(preset.appName) data protection")
                }
            } catch {
                if !BiometricAuth.isUserCancellation(error) { authError = error }
            }
        }
    }

    private func update() {
        isUpdating = true
        Task {
            defer { isUpdating = false }
            do {
                try await policyStore.updateAll(preset.rules, reason: "Update \(preset.appName) data protection to latest definition")
            } catch {
                if !BiometricAuth.isUserCancellation(error) { authError = error }
            }
        }
    }
}

// MARK: - FettleDrafts

private struct FettleDrafts: Identifiable {
    let id = UUID()
    let rules: [FAARule]
}
