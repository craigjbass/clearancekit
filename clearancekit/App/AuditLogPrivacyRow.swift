//
//  AuditLogPrivacyRow.swift
//  clearancekit
//
//  The Setup row that shows and changes whether the system log shows file
//  paths and user names.
//

import SwiftUI

struct AuditLogPrivacyRow: View {
    // The description wraps to its full height at any width. Without a minimum
    // width, the row's minimum height at the window's minimum size is thousands
    // of points, AppKit cannot size the window, and the window draws no content.
    private static let minimumDescriptionWidth: CGFloat = 280

    @ObservedObject var store: AuditLogPrivacyStore
    @State private var isSaving = false
    @State private var saveError: Error?

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Show Paths in System Log")
                    .font(.headline)
                Text(description)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(minWidth: Self.minimumDescriptionWidth, alignment: .leading)
            Spacer()
            toggle
        }
        .padding()
        .alert(PolicyServiceError.alertTitle(for: saveError), isPresented: Binding(
            get: { saveError != nil },
            set: { if !$0 { saveError = nil } }
        )) {
            Button("OK") { saveError = nil }
        } message: {
            if let saveError {
                Text(saveError.localizedDescription)
            }
        }
    }

    @ViewBuilder
    private var toggle: some View {
        switch store.setting {
        case .none:
            ProgressView()
                .controlSize(.small)
        case .some(let setting):
            Toggle("", isOn: Binding(
                get: { setting.effectiveSensitiveFields == .visible },
                set: { change(to: $0 ? .visible : .redacted) }
            ))
            .labelsHidden()
            .disabled(isSaving || setting.control == .profile)
        }
    }

    private var description: String {
        switch store.setting?.control {
        case .none:
            return "Waiting for the system extension."
        case .profile:
            return "Set by your organization's configuration profile."
        case .user:
            return "When this is off, the system log hides file paths, process paths and user names in file access entries. Any app that can read the system log can read them when this is on."
        }
    }

    private func change(to sensitiveFields: AuditLogSensitiveFields) {
        guard !isSaving else { return }
        isSaving = true
        Task {
            defer { isSaving = false }
            do {
                try await store.setUserSensitiveFields(sensitiveFields)
            } catch {
                if !BiometricAuth.isUserCancellation(error) { saveError = error }
            }
        }
    }
}
