//
//  MCPQuietListToolsRow.swift
//  clearancekit
//
//  The Setup row that shows and changes whether MCP agents can read and
//  change the quiet list.
//

import SwiftUI

struct MCPQuietListToolsRow: View {
    // The description wraps to its full height at any width. Without a minimum
    // width, the row's minimum height at the window's minimum size is thousands
    // of points, AppKit cannot size the window, and the window draws no content.
    private static let minimumDescriptionWidth: CGFloat = 280

    @ObservedObject var store: MCPQuietListToolsStore
    @State private var isSaving = false
    @State private var saveError: Error?

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Let AI Agents Change the Quiet List")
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
        switch store.access {
        case .none:
            ProgressView()
                .controlSize(.small)
        case .some(let access):
            Toggle("", isOn: Binding(
                get: { access == .enabled },
                set: { change(to: $0 ? .enabled : .disabled) }
            ))
            .labelsHidden()
            .disabled(isSaving)
        }
    }

    private var description: String {
        switch store.access {
        case .none:
            return "Waiting for the system extension."
        case .some:
            return "Lets connected MCP agents list, add and remove quiet list entries. A quieted app is still blocked and logged, but you no longer get a notification for it. An agent could use this to hide its own blocked access from you, so leave this off unless you need it."
        }
    }

    private func change(to access: MCPQuietListToolsAccess) {
        guard !isSaving else { return }
        isSaving = true
        Task {
            defer { isSaving = false }
            do {
                try await store.setAccess(access)
            } catch {
                if !BiometricAuth.isUserCancellation(error) { saveError = error }
            }
        }
    }
}
