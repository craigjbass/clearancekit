//
//  CELRuleListUnavailableView.swift
//  clearancekit
//

import SwiftUI

/// The text that every rule list consumer shows in place of an empty list
/// when the app does not have the CEL rule lists (AR-34).
enum CELRuleListUnavailableText {
    static func title(for reason: CELRuleListUnavailability) -> String {
        switch reason {
        case .awaitingFirstState:
            return "Loading rules from the system extension…"
        case .serviceBuildNotConfirmed:
            return "Needs the same opfilter build"
        }
    }

    static func message(for reason: CELRuleListUnavailability) -> String {
        switch reason {
        case .awaitingFirstState:
            return "ClearanceKit has not received the rules from the system extension yet. Try again in a moment."
        case .serviceBuildNotConfirmed:
            return "Rules are available when the system extension is the same version as this app. Update or reactivate the system extension."
        }
    }
}

struct CELRuleListUnavailableView: View {
    let reason: CELRuleListUnavailability

    var body: some View {
        VStack(spacing: 8) {
            switch reason {
            case .awaitingFirstState:
                ProgressView()
                Text(CELRuleListUnavailableText.title(for: reason))
                    .foregroundStyle(.secondary)
            case .serviceBuildNotConfirmed:
                Text(CELRuleListUnavailableText.title(for: reason))
                    .font(.headline)
                Text(CELRuleListUnavailableText.message(for: reason))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .frame(maxWidth: .infinity)
        .padding()
    }
}
