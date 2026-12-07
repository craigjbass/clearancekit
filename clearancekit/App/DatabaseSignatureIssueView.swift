//
//  DatabaseSignatureIssueView.swift
//  clearancekit
//

import SwiftUI

struct DatabaseSignatureIssueView: View {
    let issue: PendingSignatureIssue
    let onResolve: (_ approved: Bool) -> Void

    @State private var isConfirmingClear = false
    @State private var isAuthenticating = false
    @State private var authError: Error? = nil

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            suspectDataList
            Divider()
            footer
        }
        .frame(width: 600, height: 480)
        .confirmationDialog(
            "Discard all suspect data?",
            isPresented: $isConfirmingClear,
            titleVisibility: .visible
        ) {
            Button("Discard Suspect Data", role: .destructive) {
                onResolve(false)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every list shown here will be emptied and cannot be recovered. Suspect feature flags return to their protective defaults. Lists that passed verification are not changed.")
        }
        .alert("Authentication Failed", isPresented: Binding(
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

    // MARK: - Header

    private var header: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .font(.title2)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 4) {
                Text("Database Signature Issue Detected")
                    .font(.headline)
                Text("The stored data cannot be cryptographically verified and may have been tampered with. Review the entries below that would become active if you approve, then authenticate to sign them — or discard all suspect data.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
        }
        .padding()
    }

    // MARK: - Suspect data list

    @ViewBuilder
    private var suspectDataList: some View {
        if !issue.hasSuspectData {
            VStack {
                Spacer()
                Text("The suspect lists are empty. Approve to sign them, or discard them.")
                    .foregroundStyle(.secondary)
                Spacer()
            }
        } else {
            List {
                if !issue.suspectRules.isEmpty {
                    Section("Suspect Rules (\(issue.suspectRules.count))") {
                        ForEach(issue.suspectRules) { rule in
                            SuspectRuleRow(rule: rule)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectCELRules.isEmpty {
                    Section("Suspect CEL Rules (\(issue.suspectCELRules.count))") {
                        ForEach(Array(issue.suspectCELRules.enumerated()), id: \.offset) { _, definition in
                            SuspectCELRuleRow(definition: definition)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectAllowlist.isEmpty {
                    Section("Suspect Allowlist Entries (\(issue.suspectAllowlist.count))") {
                        ForEach(issue.suspectAllowlist) { entry in
                            SuspectProcessEntryRow(entry: entry.matchCriteria)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectAncestorAllowlist.isEmpty {
                    Section("Suspect Ancestor Allowlist Entries (\(issue.suspectAncestorAllowlist.count))") {
                        ForEach(issue.suspectAncestorAllowlist) { entry in
                            SuspectProcessEntryRow(entry: entry.matchCriteria)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectQuietList.isEmpty {
                    Section("Suspect Quiet List Entries (\(issue.suspectQuietList.count))") {
                        ForEach(issue.suspectQuietList) { entry in
                            SuspectProcessEntryRow(entry: entry.matchCriteria)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectJailRules.isEmpty {
                    Section("Suspect Jail Rules (\(issue.suspectJailRules.count))") {
                        ForEach(issue.suspectJailRules) { rule in
                            SuspectJailRuleRow(rule: rule)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectBundleUpdaterSignatures.isEmpty {
                    Section("Suspect Bundle Updaters (\(issue.suspectBundleUpdaterSignatures.count))") {
                        ForEach(issue.suspectBundleUpdaterSignatures) { signature in
                            Text("\(signature.teamID):\(signature.signingID)")
                                .font(.system(.body, design: .monospaced))
                                .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectFeatureFlags.isEmpty {
                    Section("Suspect Feature Flags (\(issue.suspectFeatureFlags.count))") {
                        ForEach(issue.suspectFeatureFlags, id: \.id) { flag in
                            HStack {
                                Text(flag.name)
                                    .font(.system(.body, design: .monospaced))
                                Spacer()
                                Text(flag.enabled ? "On" : "Off")
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
                if !issue.suspectDisabledBaselineSigningIDs.isEmpty {
                    Section("Suspect Disabled Baseline Entries (\(issue.suspectDisabledBaselineSigningIDs.count))") {
                        ForEach(issue.suspectDisabledBaselineSigningIDs, id: \.self) { signingID in
                            Text(signingID)
                                .font(.system(.body, design: .monospaced))
                                .padding(.vertical, 4)
                        }
                    }
                }
            }
            .listStyle(.inset)
        }
    }

    // MARK: - Footer

    private var footer: some View {
        HStack {
            Button(role: .destructive) {
                isConfirmingClear = true
            } label: {
                Label("Discard Suspect Data", systemImage: "trash")
            }
            Spacer()
            Button {
                Task {
                    isAuthenticating = true
                    defer { isAuthenticating = false }
                    do {
                        try await BiometricAuth.authenticate(
                            reason: "Approve and re-sign the database contents"
                        )
                        onResolve(true)
                    } catch {
                        authError = error
                    }
                }
            } label: {
                Label(
                    isAuthenticating ? "Authenticating…" : "Approve & Sign",
                    systemImage: "touchid"
                )
            }
            .buttonStyle(.borderedProminent)
            .disabled(isAuthenticating)
        }
        .padding()
    }
}

// MARK: - SuspectRuleRow

private struct SuspectRuleRow: View {
    let rule: FAARule

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(rule.protectedPathPrefix)
                .font(.system(.body, design: .monospaced))
                .fontWeight(.semibold)
            RuleCriteriaList(rule: rule)
        }
    }
}

// MARK: - SuspectCELRuleRow

private struct SuspectCELRuleRow: View {
    let definition: CELRuleDefinition

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(definition.title)
                .fontWeight(.semibold)
            Text(definition.appliesPath)
                .font(.system(.body, design: .monospaced))
            if let appliesCondition = definition.appliesCondition {
                Text("When: \(appliesCondition)")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            Text("Evaluate: \(definition.evaluation)")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
        }
    }
}

// MARK: - SuspectProcessEntryRow

private struct SuspectProcessEntryRow: View {
    let entry: ProcessMatchCriteria

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                let identifier = entry.signingID.isEmpty ? entry.processPath : entry.signingID
                Text(identifier)
                    .font(.system(.body, design: .monospaced))
                if !entry.signingID.isEmpty && !entry.processPath.isEmpty {
                    Text(entry.processPath)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if entry.platformBinary {
                TagBadge("apple")
            } else if !entry.teamID.isEmpty {
                TagBadge(entry.teamID)
            }
        }
    }
}

// MARK: - SuspectJailRuleRow

private struct SuspectJailRuleRow: View {
    let rule: JailRule

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(rule.name)
                .fontWeight(.semibold)
            Text(rule.jailedSignature.description)
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
            ForEach(rule.allowedPathPrefixes, id: \.self) { prefix in
                Text(prefix)
                    .font(.system(.caption, design: .monospaced))
            }
        }
    }
}
