//
//  ProcessTreeWizardSheet.swift
//  clearancekit
//

import AppKit
import SwiftUI

struct ProcessTreeWizardSheet: View {
    @EnvironmentObject private var jailStore: JailStore
    @EnvironmentObject private var celRuleStore: CELRuleStore
    @EnvironmentObject private var protectionStore: AppProtectionStore
    let process: RunningProcessInfo
    @Environment(\.dismiss) private var dismiss

    @State private var destination: WizardDestination?
    @State private var appProtectionDraft: ProtectionDraft?
    @State private var writeError: Error? = nil
    @StateObject private var saveGate = WriteInProgressGate()

    private enum WizardDestination {
        case policyRule, jailRule, appProtection
    }

    var body: some View {
        destinationView
            .writeFailureAlert($writeError)
    }

    /// Runs a write, then closes the sheet. A failed write keeps the sheet open
    /// and shows the error. A second save while the first write runs is ignored.
    private func saveThenDismiss(_ write: @escaping () async throws -> Void) {
        Task {
            await saveGate.run {
                do {
                    try await write()
                    dismiss()
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { writeError = error }
                }
            }
        }
    }

    @ViewBuilder
    private var destinationView: some View {
        switch destination {
        case .none:
            typePicker
        case .policyRule:
            RuleEditView(prefilledFrom: process, isSaving: saveGate.isWriting) { definition in
                saveThenDismiss { try await celRuleStore.save(definition, mode: .add) }
            } onCancel: {
                destination = nil
            }
        case .jailRule:
            JailRuleEditView(prefilledFrom: process, isSaving: saveGate.isWriting, onSave: { rule in
                saveThenDismiss { try await jailStore.add(rule) }
            }, onCancel: {
                destination = nil
            })
        case .appProtection:
            if let draft = appProtectionDraft {
                ProtectionFettleView(
                    initialDraft: draft,
                    saveLabel: "Create Protection"
                ) { finalDraft in
                    saveThenDismiss { try await protectionStore.create(from: finalDraft) }
                } onCancel: {
                    destination = nil
                }
            }
        }
    }

    private func handleAppProtectionSelection() {
        guard let bundleURL = appBundleURL(from: process.path),
              let info = AppBundleIntrospector.inspect(appURL: bundleURL) else {
            appProtectionDraft = ProtectionDraft(prefilledFrom: process)
            destination = .appProtection
            return
        }

        let rules = AppBundleIntrospector.generateRules(from: info)
        guard rules.isEmpty else {
            appProtectionDraft = ProtectionDraft.from(rules: rules, appInfo: info)
            destination = .appProtection
            return
        }

        // No auto-detectable paths — hand off to the normal discovery-session flow.
        saveThenDismiss { try await protectionStore.add(from: bundleURL) }
    }

    private var isInAppBundle: Bool {
        appBundleURL(from: process.path) != nil
    }

    private func appBundleURL(from processPath: String) -> URL? {
        var url = URL(fileURLWithPath: processPath).deletingLastPathComponent()
        while url.pathComponents.count > 1 {
            if url.pathExtension == "app" { return url }
            url = url.deletingLastPathComponent()
        }
        return nil
    }

    private var typePicker: some View {
        VStack(spacing: 0) {
            processHeader
            Divider()
            typeCards
            Divider()
            HStack {
                Button("Cancel") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
            }
            .padding()
        }
        .frame(width: 560)
    }

    private var processHeader: some View {
        HStack(spacing: 12) {
            Image(nsImage: {
                let img = NSWorkspace.shared.icon(forFile: process.path)
                img.size = NSSize(width: 40, height: 40)
                return img
            }())
            VStack(alignment: .leading, spacing: 2) {
                Text(URL(fileURLWithPath: process.path).lastPathComponent)
                    .font(.headline)
                Text(process.path)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if !process.signingID.isEmpty {
                    Text("\(process.teamID.isEmpty ? "Apple" : process.teamID) · \(process.signingID)")
                        .font(.caption2)
                        .foregroundStyle(.tertiary)
                }
            }
            Spacer()
        }
        .padding()
    }

    private var typeCards: some View {
        HStack(spacing: 12) {
            WizardTypeCard(
                systemImage: "doc.badge.plus",
                title: "Policy Rule",
                description: "Control which processes may read or write specific file paths."
            ) { destination = .policyRule }

            WizardTypeCard(
                systemImage: "lock.rectangle.on.rectangle",
                title: "Jail Rule",
                description: "Confine this process to a defined set of allowed paths."
            ) { destination = .jailRule }

            WizardTypeCard(
                systemImage: "shield.lefthalf.filled",
                title: "App Protection",
                description: "Protect this app's data directories from other processes.",
                isEnabled: isInAppBundle
            ) { handleAppProtectionSelection() }
        }
        .padding()
    }
}

// MARK: - WizardTypeCard

private struct WizardTypeCard: View {
    let systemImage: String
    let title: String
    let description: String
    var isEnabled: Bool = true
    let action: () -> Void

    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            VStack(spacing: 10) {
                Image(systemName: systemImage)
                    .font(.system(size: 28))
                    .foregroundStyle(isEnabled ? Color.accentColor : Color.secondary)
                Text(title)
                    .font(.headline)
                Text(description)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(16)
            .frame(maxWidth: .infinity, minHeight: 130)
            .background(isEnabled && isHovered ? Color.accentColor.opacity(0.08) : Color.secondary.opacity(0.06))
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(isEnabled && isHovered ? Color.accentColor.opacity(0.5) : Color.clear, lineWidth: 1.5)
            )
            .opacity(isEnabled ? 1 : 0.4)
        }
        .buttonStyle(.plain)
        .disabled(!isEnabled)
        .onHover { isHovered = $0 }
    }
}
