//
//  ListRowComponents.swift
//  clearancekit
//

import SwiftUI

struct CriterionGroup: View {
    let label: String
    let values: [String]

    init(_ label: String, _ values: [String]) {
        self.label = label
        self.values = values
    }

    var body: some View {
        if !values.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                ForEach(values, id: \.self) { value in
                    Text(value)
                        .font(.system(.caption, design: .monospaced))
                }
            }
        }
    }
}

struct RuleCriteriaList: View {
    let rule: FAARule

    var body: some View {
        CriterionGroup("Allowed process paths", rule.allowedProcessPaths)
        CriterionGroup("Allowed signatures", rule.allowedSignatures.map(\.description))
        CriterionGroup("Allowed ancestor paths", rule.allowedAncestorProcessPaths)
        CriterionGroup("Allowed ancestor signatures", rule.allowedAncestorSignatures.map(\.description))
    }
}

struct TagBadge: View {
    let label: String

    init(_ label: String) {
        self.label = label
    }

    var body: some View {
        Text(label)
            .font(.caption2)
            .foregroundStyle(.secondary)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(Color.secondary.opacity(0.15))
            .clipShape(RoundedRectangle(cornerRadius: 3))
    }
}

struct EditDeleteButtons: View {
    let onEdit: () -> Void
    let onDelete: () -> Void

    var body: some View {
        Button { onEdit() } label: {
            Image(systemName: "pencil")
        }
        .buttonStyle(.borderless)
        Button { onDelete() } label: {
            Image(systemName: "trash")
                .foregroundColor(.red)
        }
        .buttonStyle(.borderless)
    }
}
