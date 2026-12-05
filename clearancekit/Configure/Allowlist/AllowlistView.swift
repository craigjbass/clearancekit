//
//  AllowlistView.swift
//  clearancekit
//

import SwiftUI

struct AllowlistView: View {
    @StateObject private var allowlistStore = AllowlistStore.shared
    @StateObject private var quietListStore = QuietListStore.shared
    @StateObject private var riskGate = AllowRiskGate()
    @State private var isAddingQuietEntry = false
    @State private var isAddingEntry = false
    @State private var isAddingAncestorEntry = false
    @State private var editingEntry: AllowlistEntry? = nil
    @State private var editingAncestorEntry: AncestorAllowlistEntry? = nil
    @State private var authError: Error? = nil
    @StateObject private var saveGate = WriteInProgressGate()

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            entryList
        }
        .navigationTitle("Allowlist")
        .sheet(isPresented: $isAddingEntry) {
            AllowlistEntryEditView(isSaving: saveGate.isWriting) { entry in
                riskGate.submit([riskReviewItem(for: entry)]) {
                    Task {
                        await saveGate.run {
                            do {
                                try await allowlistStore.add(entry)
                                isAddingEntry = false
                            } catch {
                                if !BiometricAuth.isUserCancellation(error) { authError = error }
                            }
                        }
                    }
                }
            } onCancel: {
                isAddingEntry = false
            }
            .allowRiskConfirmation(riskGate)
        }
        .sheet(isPresented: $isAddingAncestorEntry) {
            AncestorAllowlistEntryEditView(isSaving: saveGate.isWriting) { entry in
                riskGate.submit([riskReviewItem(for: entry)]) {
                    Task {
                        await saveGate.run {
                            do {
                                try await allowlistStore.addAncestor(entry)
                                isAddingAncestorEntry = false
                            } catch {
                                if !BiometricAuth.isUserCancellation(error) { authError = error }
                            }
                        }
                    }
                }
            } onCancel: {
                isAddingAncestorEntry = false
            }
            .allowRiskConfirmation(riskGate)
        }
        .sheet(item: $editingEntry) { entry in
            AllowlistEntryEditView(existing: entry, isSaving: saveGate.isWriting) { updated in
                riskGate.submit([riskReviewItem(for: updated)]) {
                    Task {
                        await saveGate.run {
                            do {
                                try await allowlistStore.update(updated)
                                editingEntry = nil
                            } catch {
                                if !BiometricAuth.isUserCancellation(error) { authError = error }
                            }
                        }
                    }
                }
            } onCancel: {
                editingEntry = nil
            }
            .allowRiskConfirmation(riskGate)
        }
        .sheet(item: $editingAncestorEntry) { entry in
            AncestorAllowlistEntryEditView(existing: entry, isSaving: saveGate.isWriting) { updated in
                riskGate.submit([riskReviewItem(for: updated)]) {
                    Task {
                        await saveGate.run {
                            do {
                                try await allowlistStore.updateAncestor(updated)
                                editingAncestorEntry = nil
                            } catch {
                                if !BiometricAuth.isUserCancellation(error) { authError = error }
                            }
                        }
                    }
                }
            } onCancel: {
                editingAncestorEntry = nil
            }
            .allowRiskConfirmation(riskGate)
        }
        .sheet(isPresented: $isAddingQuietEntry) {
            QuietListEntryEditView(isSaving: saveGate.isWriting) { entry in
                Task {
                    await saveGate.run {
                        do {
                            try await quietListStore.add(entry)
                            isAddingQuietEntry = false
                        } catch {
                            if !BiometricAuth.isUserCancellation(error) { authError = error }
                        }
                    }
                }
            } onCancel: {
                isAddingQuietEntry = false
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

    private var toolbar: some View {
        HStack {
            Spacer()
            Button("Add Quiet Entry") { isAddingQuietEntry = true }
            Button("Add Ancestor Entry") { isAddingAncestorEntry = true }
            Button("Add Entry") { isAddingEntry = true }
        }
        .padding()
        .background(Color(NSColor.windowBackgroundColor))
    }

    private func riskReviewItem(for entry: AllowlistEntry) -> RiskReviewItem {
        RiskReviewItem(label: entry.signingID.isEmpty ? entry.processPath : entry.signingID, risk: allowRisk(for: entry))
    }

    private func riskReviewItem(for entry: AncestorAllowlistEntry) -> RiskReviewItem {
        RiskReviewItem(label: entry.signingID.isEmpty ? entry.processPath : entry.signingID, risk: allowRisk(for: entry))
    }

    private func changeBaselineEntry(_ entry: AllowlistEntry) {
        Task {
            await saveGate.run {
                do {
                    switch allowlistStore.baselineEntryState(of: entry) {
                    case .enabled:
                        try await allowlistStore.disableBaselineEntry(entry)
                    case .disabledByUser:
                        try await allowlistStore.enableBaselineEntry(entry)
                    case .disabledByManagedProfile:
                        return
                    }
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { authError = error }
                }
            }
        }
    }

    @ViewBuilder
    private var entryList: some View {
        List {
            if !allowlistStore.baselineEntries.isEmpty {
                Section("Baseline Entries") {
                    ForEach(allowlistStore.baselineEntries) { entry in
                        HStack(alignment: .top) {
                            AllowlistEntryRow(entry: entry, source: .baseline, isEditable: false, onEdit: { }, onDelete: { })
                            if !entry.signingID.isEmpty {
                                BaselineEntryToggle(state: allowlistStore.baselineEntryState(of: entry)) {
                                    changeBaselineEntry(entry)
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            if !allowlistStore.managedEntries.isEmpty {
                Section("Managed Profile Entries") {
                    ForEach(allowlistStore.managedEntries) { entry in
                        VStack(alignment: .leading, spacing: 4) {
                            AllowlistEntryRow(entry: entry, source: .managed, isEditable: false, onEdit: { }, onDelete: { })
                            let risk = allowRisk(for: entry)
                            if risk != .noKnownRisk {
                                AllowRiskBadge(risk: risk)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            if !allowlistStore.userEntries.isEmpty {
                Section("User Entries") {
                    ForEach(allowlistStore.userEntries) { entry in
                        AllowlistEntryRow(entry: entry, source: .user, isEditable: true, onEdit: {
                            editingEntry = entry
                        }, onDelete: {
                            Task {
                                await saveGate.run {
                                    do {
                                        try await allowlistStore.remove(entry)
                                    } catch {
                                        if !BiometricAuth.isUserCancellation(error) { authError = error }
                                    }
                                }
                            }
                        })
                        .padding(.vertical, 4)
                    }
                }
            }
            if !allowlistStore.managedAncestorEntries.isEmpty {
                Section("Managed Profile Ancestor Entries") {
                    ForEach(allowlistStore.managedAncestorEntries) { entry in
                        VStack(alignment: .leading, spacing: 4) {
                            AncestorAllowlistEntryRow(entry: entry, isEditable: false, onEdit: { }, onDelete: { })
                            let risk = allowRisk(for: entry)
                            if risk != .noKnownRisk {
                                AllowRiskBadge(risk: risk)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            if !allowlistStore.userAncestorEntries.isEmpty {
                Section("User Ancestor Entries") {
                    ForEach(allowlistStore.userAncestorEntries) { entry in
                        AncestorAllowlistEntryRow(entry: entry, isEditable: true, onEdit: {
                            editingAncestorEntry = entry
                        }, onDelete: {
                            Task {
                                await saveGate.run {
                                    do {
                                        try await allowlistStore.removeAncestor(entry)
                                    } catch {
                                        if !BiometricAuth.isUserCancellation(error) { authError = error }
                                    }
                                }
                            }
                        })
                        .padding(.vertical, 4)
                    }
                }
            }
            Section("Baseline Quiet List") {
                ForEach(quietListStore.baselineEntries) { entry in
                    QuietListEntryRow(entry: entry, source: .baseline, onDelete: { })
                        .padding(.vertical, 4)
                }
            }
            if !quietListStore.managedEntries.isEmpty {
                Section("Managed Profile Quiet List") {
                    ForEach(quietListStore.managedEntries) { entry in
                        QuietListEntryRow(entry: entry, source: .managed, onDelete: { })
                            .padding(.vertical, 4)
                    }
                }
            }
            if !quietListStore.userEntries.isEmpty {
                Section("User Quiet List") {
                    ForEach(quietListStore.userEntries) { entry in
                        QuietListEntryRow(entry: entry, source: .user) {
                            Task {
                                await saveGate.run {
                                    do {
                                        try await quietListStore.remove(entry)
                                    } catch {
                                        if !BiometricAuth.isUserCancellation(error) { authError = error }
                                    }
                                }
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
        }
        .listStyle(.inset)
    }
}

// MARK: - AllowlistEntryRow

private func suggestBaselineIssueURL(signingID: String) -> URL? {
    guard !signingID.isEmpty else { return nil }
    let title = "Add `\(signingID)` to baseline allowlist"
    let body = "**Signing ID**: `\(signingID)`\n\nThis Apple platform binary should be added to the baseline global allowlist."
    var components = URLComponents(string: "https://github.com/craigjbass/clearancekit/issues/new")
    components?.queryItems = [
        URLQueryItem(name: "title", value: title),
        URLQueryItem(name: "body", value: body),
    ]
    return components?.url
}

private enum AllowlistEntrySource { case baseline, managed, user }

private struct AllowlistEntryRow: View {
    let entry: AllowlistEntry
    let source: AllowlistEntrySource
    let isEditable: Bool
    let onEdit: () -> Void
    let onDelete: () -> Void

    private var issueURL: URL? {
        guard entry.platformBinary else { return nil }
        guard allowRisk(for: entry) == .noKnownRisk else { return nil }
        return suggestBaselineIssueURL(signingID: entry.signingID)
    }

    private var issueButtonLabel: String {
        source == .baseline ? "Report an issue" : "Suggest for baseline"
    }

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    AllowlistEntryIdentity(criteria: entry.matchCriteria)
                    if source == .baseline {
                        TagBadge("baseline")
                    }
                }
                AllowlistEntrySecondaryPath(criteria: entry.matchCriteria)
            }
            Spacer()
            if let url = issueURL {
                Button { NSWorkspace.shared.open(url) } label: {
                    Label(issueButtonLabel, systemImage: "ladybug")
                }
                .buttonStyle(.bordered)
                .controlSize(.mini)
            }
            if isEditable {
                EditDeleteButtons(onEdit: onEdit, onDelete: onDelete)
            }
        }
    }
}

// MARK: - BaselineEntryToggle

private struct BaselineEntryToggle: View {
    let state: BaselineEntryState
    let onChange: () -> Void

    var body: some View {
        switch state {
        case .enabled:
            Button("Disable", action: onChange)
                .buttonStyle(.bordered)
                .controlSize(.mini)
                .help("Remove this process from the global allowlist. It then gets the normal rule checks.")
        case .disabledByUser:
            HStack(spacing: 6) {
                TagBadge("disabled")
                Button("Enable", action: onChange)
                    .buttonStyle(.bordered)
                    .controlSize(.mini)
            }
        case .disabledByManagedProfile:
            TagBadge("disabled by profile")
        }
    }
}

// MARK: - AncestorAllowlistEntryRow

private struct AncestorAllowlistEntryRow: View {
    let entry: AncestorAllowlistEntry
    let isEditable: Bool
    let onEdit: () -> Void
    let onDelete: () -> Void

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Image(systemName: "arrow.up.right.square")
                        .foregroundStyle(.secondary)
                        .font(.caption)
                    AllowlistEntryIdentity(criteria: entry.matchCriteria)
                    TagBadge("ancestor")
                }
                AllowlistEntrySecondaryPath(criteria: entry.matchCriteria)
            }
            Spacer()
            if isEditable {
                EditDeleteButtons(onEdit: onEdit, onDelete: onDelete)
            }
        }
    }
}

// MARK: - Allowlist entry row parts

private struct AllowlistEntryIdentity: View {
    let criteria: ProcessMatchCriteria

    var body: some View {
        Text(criteria.signingID.isEmpty ? criteria.processPath : criteria.signingID)
            .font(.system(.body, design: .monospaced))
            .lineLimit(1)
        if criteria.platformBinary {
            TagBadge("apple")
        } else if !criteria.teamID.isEmpty {
            TagBadge(criteria.teamID)
        }
    }
}

private struct AllowlistEntrySecondaryPath: View {
    let criteria: ProcessMatchCriteria

    var body: some View {
        if !criteria.signingID.isEmpty && !criteria.processPath.isEmpty {
            Text(criteria.processPath)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
    }
}

// MARK: - AllowlistEntryEditView

enum ProcessMatchType: String, CaseIterable {
    case signingID = "Signing ID"
    case processPath = "Process Path"
}

struct AllowlistEntryEditView: View {
    let existing: AllowlistEntry?
    let isSaving: Bool
    let onSave: (AllowlistEntry) -> Void
    let onCancel: () -> Void

    init(existing: AllowlistEntry? = nil, isSaving: Bool, onSave: @escaping (AllowlistEntry) -> Void, onCancel: @escaping () -> Void) {
        self.existing = existing
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
    }

    var body: some View {
        ProcessAllowlistEntryForm(
            existing: existing,
            copy: ProcessAllowlistEntryFormCopy(
                addTitle: "Add Allowlist Entry",
                editTitle: "Edit Allowlist Entry",
                explanation: nil,
                pickerLabel: "Match by",
                signingIDPlaceholder: "com.example.app",
                processPathPlaceholder: "/usr/bin/example"
            ),
            isSaving: isSaving,
            onSave: onSave,
            onCancel: onCancel
        )
    }
}

// MARK: - AncestorAllowlistEntryEditView

struct AncestorAllowlistEntryEditView: View {
    let existing: AncestorAllowlistEntry?
    let isSaving: Bool
    let onSave: (AncestorAllowlistEntry) -> Void
    let onCancel: () -> Void

    init(existing: AncestorAllowlistEntry? = nil, isSaving: Bool, onSave: @escaping (AncestorAllowlistEntry) -> Void, onCancel: @escaping () -> Void) {
        self.existing = existing
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
    }

    var body: some View {
        ProcessAllowlistEntryForm(
            existing: existing,
            copy: ProcessAllowlistEntryFormCopy(
                addTitle: "Add Ancestor Allowlist Entry",
                editTitle: "Edit Ancestor Allowlist Entry",
                explanation: "Allow access when any ancestor process in the calling chain matches this entry.",
                pickerLabel: "Match ancestor by",
                signingIDPlaceholder: "com.example.terminal",
                processPathPlaceholder: "/usr/bin/bash"
            ),
            isSaving: isSaving,
            onSave: onSave,
            onCancel: onCancel
        )
    }
}

// MARK: - ProcessAllowlistEntryForm

private struct ProcessAllowlistEntryFormCopy {
    let addTitle: String
    let editTitle: String
    let explanation: String?
    let pickerLabel: String
    let signingIDPlaceholder: String
    let processPathPlaceholder: String
}

private struct ProcessAllowlistEntryForm<Scope: AllowlistMatchScope>: View {
    @State private var matchType: ProcessMatchType
    @State private var value: String
    @State private var platformBinary: Bool
    @State private var teamID: String

    private let existing: ProcessAllowlistEntry<Scope>?
    private let copy: ProcessAllowlistEntryFormCopy
    private let isSaving: Bool
    let onSave: (ProcessAllowlistEntry<Scope>) -> Void
    let onCancel: () -> Void

    init(
        existing: ProcessAllowlistEntry<Scope>?,
        copy: ProcessAllowlistEntryFormCopy,
        isSaving: Bool,
        onSave: @escaping (ProcessAllowlistEntry<Scope>) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.existing = existing
        self.copy = copy
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
        if let e = existing {
            _matchType      = State(initialValue: e.signingID.isEmpty ? .processPath : .signingID)
            _value          = State(initialValue: e.signingID.isEmpty ? e.processPath : e.signingID)
            _platformBinary = State(initialValue: e.platformBinary)
            _teamID         = State(initialValue: e.teamID)
        } else {
            _matchType      = State(initialValue: .signingID)
            _value          = State(initialValue: "")
            _platformBinary = State(initialValue: false)
            _teamID         = State(initialValue: "")
        }
    }

    private var isValid: Bool { !value.trimmingCharacters(in: .whitespaces).isEmpty }
    private var isEditing: Bool { existing != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(isEditing ? copy.editTitle : copy.addTitle)
                .font(.headline)
                .padding()

            if let explanation = copy.explanation {
                Text(explanation)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal)
                    .padding(.bottom, 4)
            }

            Divider()

            Form {
                Picker(copy.pickerLabel, selection: $matchType) {
                    ForEach(ProcessMatchType.allCases, id: \.self) { type in
                        Text(type.rawValue).tag(type)
                    }
                }
                .pickerStyle(.segmented)

                TextField(
                    matchType == .signingID ? copy.signingIDPlaceholder : copy.processPathPlaceholder,
                    text: $value
                )
                .font(.system(.body, design: .monospaced))

                Toggle("Platform binary (Apple)", isOn: $platformBinary)

                if !platformBinary {
                    TextField("Team ID (optional)", text: $teamID)
                        .font(.system(.body, design: .monospaced))
                }
            }
            .padding()

            Divider()

            HStack {
                Spacer()
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Button(isEditing ? "Save" : "Add") {
                    let trimmed = value.trimmingCharacters(in: .whitespaces)
                    let entry = ProcessAllowlistEntry<Scope>(
                        id:             existing?.id ?? UUID(),
                        signingID:      matchType == .signingID   ? trimmed : "",
                        processPath:    matchType == .processPath ? trimmed : "",
                        platformBinary: platformBinary,
                        teamID:         platformBinary ? "" : teamID.trimmingCharacters(in: .whitespaces)
                    )
                    onSave(entry)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!isValid || isSaving)
            }
            .padding()
        }
        .frame(width: 420)
    }
}

// MARK: - QuietListEntryRow

private struct QuietListEntryRow: View {
    let entry: QuietListEntry
    let source: AllowlistEntrySource
    let onDelete: () -> Void

    var body: some View {
        HStack(alignment: .top) {
            HStack(spacing: 6) {
                Image(systemName: "bell.slash")
                    .foregroundStyle(.secondary)
                    .font(.caption)
                Text(entry.signingID.isEmpty ? entry.processPath : entry.signingID)
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(1)
                if entry.platformBinary {
                    badge("apple")
                } else if !entry.teamID.isEmpty {
                    badge(entry.teamID)
                }
                sourceBadge
            }
            Spacer()
            if source == .user {
                Button { onDelete() } label: {
                    Image(systemName: "trash")
                        .foregroundColor(.red)
                }
                .buttonStyle(.borderless)
            }
        }
    }

    @ViewBuilder
    private var sourceBadge: some View {
        switch source {
        case .baseline: badge("baseline")
        case .managed:  badge("managed")
        case .user:     EmptyView()
        }
    }

    private func badge(_ label: String) -> some View {
        Text(label)
            .font(.caption2)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(Color.secondary.opacity(0.15))
            .clipShape(RoundedRectangle(cornerRadius: 3))
    }
}

// MARK: - QuietListEntryEditView

struct QuietListEntryEditView: View {
    @State private var matchType: ProcessMatchType = .signingID
    @State private var value = ""
    @State private var platformBinary = false
    @State private var teamID = ""

    let isSaving: Bool
    let onSave: (QuietListEntry) -> Void
    let onCancel: () -> Void

    private var draftEntry: QuietListEntry {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        return QuietListEntry(
            id: UUID(),
            signingID: matchType == .signingID ? trimmed : "",
            processPath: matchType == .processPath ? trimmed : "",
            platformBinary: platformBinary,
            teamID: platformBinary ? "" : teamID.trimmingCharacters(in: .whitespaces)
        )
    }

    private var isValid: Bool {
        !value.trimmingCharacters(in: .whitespaces).isEmpty && draftEntry.validation == .valid
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Add Quiet List Entry")
                .font(.headline)
                .padding()

            Text("Denies from a matching process are still enforced and logged. They do not show a notification.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.horizontal)
                .padding(.bottom, 4)

            Divider()

            Form {
                Picker("Match by", selection: $matchType) {
                    ForEach(ProcessMatchType.allCases, id: \.self) { type in
                        Text(type.rawValue).tag(type)
                    }
                }
                .pickerStyle(.segmented)

                TextField(
                    matchType == .signingID ? "com.example.app" : "/usr/bin/example",
                    text: $value
                )
                .font(.system(.body, design: .monospaced))

                Toggle("Platform binary (Apple)", isOn: $platformBinary)

                if !platformBinary {
                    TextField("Team ID (optional)", text: $teamID)
                        .font(.system(.body, design: .monospaced))
                }

                if draftEntry.validation == .matchesEveryProcess {
                    Text("A signing ID of * with no team ID would silence every deny notification. Enter a team ID or choose platform binary.")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            }
            .padding()

            Divider()

            HStack {
                Spacer()
                Button("Cancel") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Button("Add") {
                    onSave(draftEntry)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!isValid || isSaving)
            }
            .padding()
        }
        .frame(width: 420)
    }
}
