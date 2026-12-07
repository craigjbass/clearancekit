//
//  AllowRiskGate.swift
//  clearancekit
//

import Foundation
import Combine

enum AllowRiskCopy {
    static let allowAnyway = "Allow anyway"
    static let cancel = "Cancel"

    static func title(for risk: AllowRisk) -> String {
        switch risk {
        case .noKnownRisk: return ""
        case .spotlightIndexer: return "Allow a Spotlight indexer?"
        case .webKitService: return "Allow a WebKit service?"
        case .responsibleProcessAllow: return "Allow an app and the processes it starts?"
        case .broadResponsibleProcessCheck: return "Check other processes as their responsible app?"
        case .signingIDFromAnyTeam: return "Allow this signing ID from any developer?"
        case .tooManyIdentitiesToCheck: return "Save a rule that could not be checked?"
        }
    }

    static func body(for risk: AllowRisk) -> String {
        switch risk {
        case .noKnownRisk: return ""
        case .spotlightIndexer: return "Spotlight indexers read files for any user on this Mac. If you allow an indexer, any account can read protected files with `mdimport` and search their contents with `mdfind`."
        case .webKitService: return "Any app that shows web content can use WebKit services to read files this entry allows."
        case .responsibleProcessAllow: return "A WebKit service opened this file for this app. If you allow this app, the rule also allows web content loaded by any process the app starts."
        case .broadResponsibleProcessCheck: return "This rule checks processes other than Apple's WebKit services as the app responsible for them. Any process that app starts can then use this rule's access."
        case .signingIDFromAnyTeam: return "This entry matches the signing ID without a team ID. Anyone can sign a program with any signing ID, so any program can use this access. Add the team ID, or turn on \"Require valid code signature\" for the rule."
        case .tooManyIdentitiesToCheck: return "This rule names too many apps and processes for ClearanceKit to check it for known risks. Review the rule yourself before you save it."
        }
    }
}

struct RiskReviewItem {
    let label: String
    let risk: AllowRisk
}

extension RiskReviewItem {
    static func items(for rules: [FAARule]) -> [RiskReviewItem] {
        rules.map { RiskReviewItem(label: $0.protectedPathPrefix, risk: allowRisk(for: $0)) }
    }

    static func items(for definitions: [CELRuleDefinition]) -> [RiskReviewItem] {
        definitions.map { RiskReviewItem(label: $0.title, risk: allowRisk(for: $0)) }
    }
}

struct PendingRiskyChange: Identifiable {
    let id = UUID()
    let riskyLabels: [String]
    let risks: [AllowRisk]
    let apply: @MainActor () -> Void
}

@MainActor
final class AllowRiskGate: ObservableObject {
    @Published private(set) var pendingChange: PendingRiskyChange?

    func submit(_ items: [RiskReviewItem], apply: @escaping @MainActor () -> Void) {
        let riskyItems = items.filter { $0.risk != .noKnownRisk }
        guard !riskyItems.isEmpty else {
            apply()
            return
        }
        var risks: [AllowRisk] = []
        for item in riskyItems where !risks.contains(item.risk) { risks.append(item.risk) }
        pendingChange = PendingRiskyChange(riskyLabels: riskyItems.map(\.label), risks: risks, apply: apply)
    }

    func allowAnyway() {
        guard let change = pendingChange else { return }
        pendingChange = nil
        change.apply()
    }

    func cancel() {
        pendingChange = nil
    }
}
