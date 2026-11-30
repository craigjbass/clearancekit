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
            "Clear all suspect data?",
            isPresented: $isConfirmingClear,
            titleVisibility: .visible
        ) {
            Button("Clear Database", role: .destructive) {
                onResolve(false)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All suspect rules, allowlist entries, quiet list entries, jail rules and updater signatures will be permanently deleted and cannot be recovered. Suspect settings return to their protective defaults.")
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
                Text("The stored data cannot be cryptographically verified and may have been tampered with. Review everything below that would become active if you approve, then authenticate to sign it — or clear the database to discard all suspect data.")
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
        let tables = issue.suspectTables
        if tables.entryCount == 0 {
            VStack {
                Spacer()
                Text("No rules, allowlist entries or settings found in the suspect data.")
                    .foregroundStyle(.secondary)
                Spacer()
            }
        } else {
            List {
                if let rules = tables.userRules, !rules.isEmpty {
                    Section("Suspect Rules (\(rules.count))") {
                        ForEach(rules) { rule in
                            SuspectRuleRow(rule: rule)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if let entries = tables.userAllowlist, !entries.isEmpty {
                    Section("Suspect Allowlist Entries (\(entries.count))") {
                        ForEach(entries) { entry in
                            SuspectProcessEntryRow(
                                signingID: entry.signingID,
                                processPath: entry.processPath,
                                platformBinary: entry.platformBinary,
                                teamID: entry.teamID
                            )
                            .padding(.vertical, 4)
                        }
                    }
                }
                if let entries = tables.userAncestorAllowlist, !entries.isEmpty {
                    Section("Suspect Ancestor Allowlist Entries (\(entries.count))") {
                        ForEach(entries) { entry in
                            SuspectProcessEntryRow(
                                signingID: entry.signingID,
                                processPath: entry.processPath,
                                platformBinary: entry.platformBinary,
                                teamID: entry.teamID
                            )
                            .padding(.vertical, 4)
                        }
                    }
                }
                if let entries = tables.userQuietList, !entries.isEmpty {
                    Section("Suspect Quiet List Entries (\(entries.count))") {
                        ForEach(entries) { entry in
                            SuspectProcessEntryRow(
                                signingID: entry.signingID,
                                processPath: entry.processPath,
                                platformBinary: entry.platformBinary,
                                teamID: entry.teamID
                            )
                            .padding(.vertical, 4)
                        }
                    }
                }
                if let rules = tables.userJailRules, !rules.isEmpty {
                    Section("Suspect Jail Rules (\(rules.count))") {
                        ForEach(rules) { rule in
                            SuspectJailRuleRow(rule: rule)
                                .padding(.vertical, 4)
                        }
                    }
                }
                if let signatures = tables.bundleUpdaterSignatures, !signatures.isEmpty {
                    Section("Suspect Updater Signatures (\(signatures.count))") {
                        ForEach(signatures) { signature in
                            Text("\(signature.teamID):\(signature.signingID)")
                                .font(.system(.body, design: .monospaced))
                                .padding(.vertical, 4)
                        }
                    }
                }
                if let flags = tables.featureFlags, !flags.isEmpty {
                    Section("Suspect Settings (\(flags.count))") {
                        ForEach(flags, id: \.id) { flag in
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
                Label("Clear Database", systemImage: "trash")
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

// MARK: - SuspectJailRuleRow

private struct SuspectJailRuleRow: View {
    let rule: JailRule

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(rule.name)
                .fontWeight(.semibold)
            Text(rule.jailedSignature.description)
                .font(.system(.caption, design: .monospaced))
            if !rule.allowedPathPrefixes.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Allowed path prefixes")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    ForEach(rule.allowedPathPrefixes, id: \.self) { prefix in
                        Text(prefix)
                            .font(.system(.caption, design: .monospaced))
                    }
                }
            }
        }
    }
}

// MARK: - SuspectProcessEntryRow

private struct SuspectProcessEntryRow: View {
    let signingID: String
    let processPath: String
    let platformBinary: Bool
    let teamID: String

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(signingID.isEmpty ? processPath : signingID)
                    .font(.system(.body, design: .monospaced))
                if !signingID.isEmpty && !processPath.isEmpty {
                    Text(processPath)
                        .font(.system(.caption, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if platformBinary {
                TagBadge("apple")
            } else if !teamID.isEmpty {
                TagBadge(teamID)
            }
        }
    }
}
