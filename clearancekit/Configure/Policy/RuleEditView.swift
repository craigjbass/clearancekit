//
//  RuleEditView.swift
//  clearancekit
//

import SwiftUI

// MARK: - RuleEditView

private enum ProcessPickerTarget: Identifiable, Hashable {
    case process
    case signature
    case ancestor
    case ancestorSignature
    case authorizedSignature
    var id: Self { self }
}

struct RuleEditView: View {
    private let existingID: UUID?
    @State private var draft: DraftRule
    @State private var processPicker: ProcessPickerTarget?
    @StateObject private var riskGate = AllowRiskGate()
    private let isSaving: Bool
    let onSave: (FAARule) -> Void
    let onCancel: () -> Void

    init(editing rule: FAARule, isSaving: Bool, onSave: @escaping (FAARule) -> Void, onCancel: @escaping () -> Void) {
        self.existingID = rule.id
        self._draft = State(initialValue: DraftRule(from: rule))
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
    }

    init(isSaving: Bool, onSave: @escaping (FAARule) -> Void, onCancel: @escaping () -> Void) {
        self.existingID = nil
        self._draft = State(initialValue: DraftRule())
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
    }

    init(prefilledFrom process: RunningProcessInfo, isSaving: Bool, onSave: @escaping (FAARule) -> Void, onCancel: @escaping () -> Void) {
        self.existingID = nil
        let effectiveTeamID = process.teamID.isEmpty ? appleTeamID : process.teamID
        let sig = "\(effectiveTeamID):\(process.signingID.isEmpty ? "*" : process.signingID)"
        var draft = DraftRule()
        if !process.path.isEmpty { draft.allowedProcessPaths = [process.path] }
        if !process.signingID.isEmpty { draft.allowedSignatures = [sig] }
        self._draft = State(initialValue: draft)
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
    }

    private var isValid: Bool {
        !draft.protectedPathPrefix.trimmingCharacters(in: .whitespaces).isEmpty && !hasWildcardResponsibleProcessCheck
    }

    private var hasWildcardResponsibleProcessCheck: Bool {
        draft.toRule(preservingID: existingID).responsibleProcessChecks.contains(where: \.containsWildcard)
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("/opt/example  or  /Users/*/Documents", text: $draft.protectedPathPrefix)
                        .font(.system(.body, design: .monospaced))
                } header: {
                    Text("Protected Path")
                } footer: {
                    Text("Protects all files and subdirectories within the specified directory. Use * to match any single path component, ** to match any number of levels.")
                        .foregroundStyle(.secondary)
                }
                if patternContainsDoubleStarComponent(draft.protectedPathPrefix) {
                    Section {
                        Picker("Parent directories", selection: $draft.doubleStarParentMatching) {
                            Text("Protect all nested directories").tag(DoubleStarParentMatching.allNestedDirectories)
                            Text("Compatibility: stop at **").tag(DoubleStarParentMatching.stopAtDoubleStar)
                        }
                    } footer: {
                        doubleStarCompatibilityWarning
                    }
                }
                Section {
                    StringListEditor(values: $draft.allowedProcessPaths)
                } header: {
                    pickerSectionHeader("Allowed Process Paths", target: .process)
                }
                Section {
                    StringListEditor(values: $draft.allowedSignatures, placeholder: "teamID:signingID")
                } header: {
                    pickerSectionHeader("Allowed Signatures", target: .signature)
                }
                Section {
                    StringListEditor(values: $draft.responsibleProcessChecks, placeholder: "teamID:signingID")
                    Button("Reset to default") {
                        draft.responsibleProcessChecks = defaultResponsibleProcessChecks.map(\.description)
                    }
                    .buttonStyle(.borderless)
                } header: {
                    Text("Check responsible process for")
                } footer: {
                    responsibleProcessWarning
                }
                Section {
                    StringListEditor(values: $draft.allowedAncestorProcessPaths)
                } header: {
                    pickerSectionHeader("Allowed Ancestor Process Paths", target: .ancestor)
                } footer: {
                    ancestryWarning
                }
                Section {
                    StringListEditor(values: $draft.allowedAncestorSignatures, placeholder: "teamID:signingID")
                } header: {
                    pickerSectionHeader("Allowed Ancestor Signatures", target: .ancestorSignature)
                }
                Section {
                    Toggle("Only enforce on writes", isOn: $draft.enforceOnWriteOnly)
                } footer: {
                    Text("When enabled, this rule only blocks operations that modify files (writes, renames, deletions, etc.). Any process may read the protected files. Use this for tamper-protection of config files where read access is not sensitive.")
                        .foregroundStyle(.secondary)
                }
                Section {
                    Toggle("Require valid code signature", isOn: $draft.requireValidSigning)
                } footer: {
                    Text("When enabled, unsigned and ad-hoc-signed processes are denied even if they match a wildcard rule.")
                        .foregroundStyle(.secondary)
                }
                Section {
                    StringListEditor(values: $draft.authorizedSignatures, placeholder: "teamID:signingID")
                } header: {
                    pickerSectionHeader("Require Touch ID", target: .authorizedSignature)
                } footer: {
                    Text("Matching processes prompt for Touch ID. A successful prompt opens a session so further accesses do not re-prompt.")
                        .foregroundStyle(.secondary)
                }
                Section {
                    Toggle("Require Touch ID for all valid signers", isOn: $draft.requiresAuthorization)
                } footer: {
                    Text("Any process with a valid code signature will be prompted for Touch ID. Unsigned processes are still denied outright.")
                        .foregroundStyle(.secondary)
                }
                if !draft.authorizedSignatures.isEmpty || draft.requiresAuthorization {
                    Section("Session inactivity") {
                        Picker("Duration", selection: $draft.authorizationSessionDuration) {
                            Text("No session").tag(TimeInterval(0))
                            Text("1 minute").tag(TimeInterval(60))
                            Text("5 minutes").tag(TimeInterval(300))
                            Text("15 minutes").tag(TimeInterval(900))
                            Text("20 minutes").tag(TimeInterval(1200))
                            Text("1 hour").tag(TimeInterval(3600))
                        }
                    }
                }
            }
            .formStyle(.grouped)

            Divider()

            HStack {
                Button("Cancel", action: onCancel)
                Spacer()
                Button("Save") {
                    let rule = draft.toRule(preservingID: existingID)
                    riskGate.submit([RiskReviewItem(label: rule.protectedPathPrefix, risk: allowRisk(for: rule))]) {
                        onSave(rule)
                    }
                }
                .disabled(!isValid || isSaving)
                .buttonStyle(.borderedProminent)
            }
            .padding()
            .allowRiskConfirmation(riskGate)
        }
        .frame(width: 520, height: 640)
        .sheet(item: $processPicker) { target in
            ProcessPickerView { process in
                let effectiveTeamID = process.teamID.isEmpty ? appleTeamID : process.teamID
                let sig = "\(effectiveTeamID):\(process.signingID.isEmpty ? "*" : process.signingID)"
                switch target {
                case .process:
                    if !process.path.isEmpty { draft.allowedProcessPaths.append(process.path) }
                    draft.allowedSignatures.append(sig)
                case .signature:
                    draft.allowedSignatures.append(sig)
                case .ancestor:
                    if !process.path.isEmpty { draft.allowedAncestorProcessPaths.append(process.path) }
                    draft.allowedAncestorSignatures.append(sig)
                case .ancestorSignature:
                    draft.allowedAncestorSignatures.append(sig)
                case .authorizedSignature:
                    draft.authorizedSignatures.append(sig)
                }
                processPicker = nil
            } onCancel: {
                processPicker = nil
            }
        }
    }

    private var hasAncestorCriteria: Bool {
        !draft.allowedAncestorProcessPaths.isEmpty || !draft.allowedAncestorSignatures.isEmpty
    }

    @ViewBuilder
    private var responsibleProcessWarning: some View {
        if hasWildcardResponsibleProcessCheck {
            Label("Wildcard entries are not allowed here. List each process by team ID and signing ID.", systemImage: "xmark.octagon.fill")
                .foregroundStyle(.red)
        }
        switch allowRisk(for: draft.toRule(preservingID: existingID)) {
        case .webKitService:
            AllowRiskBadge(risk: .webKitService)
        case .broadResponsibleProcessCheck:
            AllowRiskBadge(risk: .broadResponsibleProcessCheck)
        case .spotlightIndexer, .responsibleProcessAllow, .signingIDFromAnyTeam, .tooManyIdentitiesToCheck, .noKnownRisk:
            Text("When a listed WebKit service opens a protected file, this rule checks the app that started the service instead.")
                .foregroundStyle(.secondary)
        }
        Text("Allowing an app also allows WebKit content loaded by processes that app starts.")
            .foregroundStyle(.secondary)
    }

    @ViewBuilder
    private var ancestryWarning: some View {
        if hasAncestorCriteria {
            Label("Ancestry rules require process tree lookups which are more CPU intensive. Use a narrow protected path to minimise performance impact.", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
    }

    @ViewBuilder
    private var doubleStarCompatibilityWarning: some View {
        switch draft.doubleStarParentMatching {
        case .allNestedDirectories:
            EmptyView()
        case .stopAtDoubleStar:
            Label(LocalizedStringKey(DoubleStarCompatibilityCopy.warning), systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
    }

    @ViewBuilder
    private func pickerSectionHeader(_ title: String, target: ProcessPickerTarget) -> some View {
        HStack {
            Text(title)
            Spacer()
            Button("Pick from running processes...") { processPicker = target }
                .font(.caption)
                .buttonStyle(.borderless)
        }
    }
}

// MARK: - DraftRule

private struct DraftRule {
    var protectedPathPrefix: String = ""
    var allowedProcessPaths: [String] = []
    var allowedSignatures: [String] = []
    var allowedAncestorProcessPaths: [String] = []
    var allowedAncestorSignatures: [String] = []
    var enforceOnWriteOnly: Bool = false
    var requireValidSigning: Bool = false
    var authorizedSignatures: [String] = []
    var responsibleProcessChecks: [String] = defaultResponsibleProcessChecks.map(\.description)
    var requiresAuthorization: Bool = false
    var authorizationSessionDuration: TimeInterval = 300
    var doubleStarParentMatching: DoubleStarParentMatching = .allNestedDirectories

    init() {}

    init(from rule: FAARule) {
        self.protectedPathPrefix = rule.protectedPathPrefix
        self.allowedProcessPaths = rule.allowedProcessPaths
        self.allowedSignatures = rule.allowedSignatures.map(\.description)
        self.allowedAncestorProcessPaths = rule.allowedAncestorProcessPaths
        self.allowedAncestorSignatures = rule.allowedAncestorSignatures.map(\.description)
        self.enforceOnWriteOnly = rule.enforceOnWriteOnly
        self.requireValidSigning = rule.requireValidSigning
        self.authorizedSignatures = rule.authorizedSignatures.map(\.description)
        self.responsibleProcessChecks = rule.responsibleProcessChecks.map(\.description)
        self.requiresAuthorization = rule.requiresAuthorization
        self.authorizationSessionDuration = rule.authorizationSessionDuration
        self.doubleStarParentMatching = rule.doubleStarParentMatching
    }

    func toRule(preservingID id: UUID?) -> FAARule {
        let trimmed: (String) -> String = { $0.trimmingCharacters(in: .whitespaces) }
        let nonEmpty: ([String]) -> [String] = { $0.map(trimmed).filter { !$0.isEmpty } }
        let parseSignature: (String) -> ProcessSignature? = { s in
            guard let colonIndex = s.firstIndex(of: ":") else { return nil }
            return ProcessSignature(
                teamID: String(s[s.startIndex..<colonIndex]),
                signingID: String(s[s.index(after: colonIndex)...])
            )
        }
        return FAARule(
            id: id ?? UUID(),
            protectedPathPrefix: trimmed(protectedPathPrefix),
            allowedProcessPaths: nonEmpty(allowedProcessPaths),
            allowedSignatures: nonEmpty(allowedSignatures).compactMap(parseSignature),
            allowedAncestorProcessPaths: nonEmpty(allowedAncestorProcessPaths),
            allowedAncestorSignatures: nonEmpty(allowedAncestorSignatures).compactMap(parseSignature),
            enforceOnWriteOnly: enforceOnWriteOnly,
            requireValidSigning: requireValidSigning,
            authorizedSignatures: nonEmpty(authorizedSignatures).compactMap(parseSignature),
            requiresAuthorization: requiresAuthorization,
            authorizationSessionDuration: authorizationSessionDuration,
            doubleStarParentMatching: doubleStarParentMatching,
            responsibleProcessChecks: nonEmpty(responsibleProcessChecks).compactMap(parseSignature)
        )
    }
}

// MARK: - StringListEditor

struct StringListEditor: View {
    @Binding var values: [String]
    var placeholder: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(values.indices, id: \.self) { i in
                HStack {
                    TextField(placeholder, text: $values[i])
                        .font(.system(.body, design: .monospaced))
                    Button {
                        values.remove(at: i)
                    } label: {
                        Image(systemName: "minus.circle.fill")
                            .foregroundColor(.red)
                    }
                    .buttonStyle(.borderless)
                }
            }
            Button {
                values.append("")
            } label: {
                Label("Add", systemImage: "plus.circle")
            }
            .buttonStyle(.borderless)
        }
    }
}
