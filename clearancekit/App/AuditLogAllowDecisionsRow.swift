//
//  AuditLogAllowDecisionsRow.swift
//  clearancekit
//
//  The Setup row that shows and changes whether the system log has a line
//  for each allowed file access.
//

import SwiftUI

struct AuditLogAllowDecisionsRow: View {
    // The description wraps to its full height at any width. Without a minimum
    // width, the row's minimum height at the window's minimum size is thousands
    // of points, AppKit cannot size the window, and the window draws no content.
    private static let minimumDescriptionWidth: CGFloat = 280

    @ObservedObject var store: AuditLogAllowDecisionsStore
    @State private var isSaving = false
    @State private var saveError: Error?

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Log Allowed Access in System Log")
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
                get: { setting.effectiveAllowDecisions == .logged },
                set: { change(to: $0 ? .logged : .omitted) }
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
            return "When this is off, the system log records only blocked file access. Turn it on to also record every allowed access. This can add a large number of entries."
        }
    }

    private func change(to allowDecisions: AuditLogAllowDecisions) {
        guard !isSaving else { return }
        isSaving = true
        Task {
            defer { isSaving = false }
            do {
                try await store.setUserAllowDecisions(allowDecisions)
            } catch {
                if !BiometricAuth.isUserCancellation(error) { saveError = error }
            }
        }
    }
}
