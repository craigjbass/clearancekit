//
//  CELShadowView.swift
//  clearancekit
//

import SwiftUI

struct CELShadowView: View {
    @EnvironmentObject private var xpcClient: XPCClient
    @EnvironmentObject private var policyStore: PolicyStore
    @State private var selectedMismatchID: UUID? = nil

    private var groups: [CELShadowRuleGroup] {
        CELShadowMismatchGrouping.groups(xpcClient.celShadowMismatches)
    }

    private var knownRules: [FAARule] {
        policyStore.baselineRules
            + policyStore.managedRules
            + policyStore.userRules
            + builtInPresets.flatMap(\.rules)
    }

    var body: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 0) {
                countersRow
                Divider()
                List(selection: $selectedMismatchID) {
                    compileFailuresSection
                    mismatchesSection
                }
            }
            .frame(minWidth: 380)
            detail
                .frame(minWidth: 320, maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle("CEL Differences")
        .onAppear {
            xpcClient.beginMetricsEventStream()
            xpcClient.beginCELShadowStream()
        }
        .onDisappear {
            xpcClient.endCELShadowStream()
            xpcClient.endMetricsEventStream()
        }
    }

    // MARK: - Counters

    private var countersRow: some View {
        let snapshot = xpcClient.metricsHistory.last
        return HStack(spacing: 0) {
            counter("Evaluations", snapshot.map { "\($0.shadowEvaluatedCount)" })
            counter("Differences", snapshot.map { "\($0.shadowMismatchCount)" })
            counter("Errors", snapshot.map { "\($0.shadowErrorCount)" })
            counter("Dropped", snapshot.map { "\($0.shadowDropCount)" })
            counter("Compile failures", snapshot.map { "\($0.shadowCompileFailureCount)" })
            counter("On CEL-only paths", snapshot.map { "\($0.shadowCELOnlyCount)" })
            counter("CEL mean", snapshot.map(celMeanText))
            counter("Current engine mean", snapshot.map(currentEngineMeanText))
            counter("Rule allows cached", snapshot.map { "\($0.ruleAllowsCached)" })
            counter("Rule allows not cached", snapshot.map { "\($0.ruleAllowsUncached)" })
            counter("Rules", snapshot.map { "\($0.activeRuleCount)" })
        }
        .padding(.vertical, 8)
    }

    private func counter(_ label: String, _ text: String?) -> some View {
        VStack(spacing: 2) {
            Text(text ?? "—")
                .font(.system(.title3, design: .monospaced))
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
    }

    private func celMeanText(_ snapshot: PipelineMetricsSnapshot) -> String {
        CELShadowEvaluationTime(
            evaluatedCount: snapshot.shadowEvaluatedCount,
            totalNanoseconds: snapshot.shadowEvaluationNanoseconds
        ).text
    }

    private func currentEngineMeanText(_ snapshot: PipelineMetricsSnapshot) -> String {
        CELShadowEvaluationTime(
            evaluatedCount: snapshot.shadowEvaluatedCount,
            totalNanoseconds: snapshot.currentEngineEvaluationNanoseconds
        ).text
    }

    // MARK: - Lists

    @ViewBuilder
    private var compileFailuresSection: some View {
        if !xpcClient.celShadowCompileFailures.isEmpty {
            Section("Rules that could not be compared") {
                ForEach(xpcClient.celShadowCompileFailures, id: \.ruleID) { failure in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(failure.rulePath)
                            .font(.body.monospaced())
                        Text("\(compileStageLabel(failure.stage)): \(failure.errorText)")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                    .padding(.vertical, 2)
                }
            }
        }
    }

    @ViewBuilder
    private var mismatchesSection: some View {
        if groups.isEmpty {
            Text("No differences recorded. The new engine agrees with the current engine on every event so far.")
                .foregroundStyle(.secondary)
        }
        ForEach(groups) { group in
            Section("\(group.rulePath) — \(group.mismatches.count)") {
                ForEach(group.mismatches, id: \.correlationID) { mismatch in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(mismatch.path)
                            .font(.body.monospaced())
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text("\(decisionLabel(mismatch.currentDecisionKind)) → \(decisionLabel(mismatch.celDecisionKind)) · \(mismatch.timestamp.formatted(date: .omitted, time: .standard))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 2)
                    .tag(mismatch.correlationID)
                }
            }
        }
    }

    // MARK: - Detail

    @ViewBuilder
    private var detail: some View {
        if let mismatch = xpcClient.celShadowMismatches.first(where: { $0.correlationID == selectedMismatchID }) {
            CELShadowMismatchDetail(mismatch: mismatch, rule: knownRules.first { $0.id == mismatch.ruleID })
        } else {
            Text("Select a difference to see both decisions, the event and the rule.")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

private func decisionLabel(_ kind: CELShadowDecisionKind) -> String {
    switch kind {
    case .allowed: return "Allowed"
    case .denied: return "Denied"
    case .requiresAuthorization: return "Needs authorization"
    case .noRuleApplies: return "No rule applies"
    case .error: return "Error"
    }
}

private func compileStageLabel(_ stage: CELShadowCompileStage) -> String {
    switch stage {
    case .parse: return "Syntax error"
    case .typeCheck: return "Type error"
    case .costLimit: return "Too costly to run"
    }
}

// MARK: - Detail view

private struct CELShadowMismatchDetail: View {
    let mismatch: CELShadowMismatch
    let rule: FAARule?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                section("Decisions") {
                    row("Current engine", decisionLabel(mismatch.currentDecisionKind))
                    row("CEL engine", decisionLabel(mismatch.celDecisionKind))
                    if let celError = mismatch.celError {
                        row("CEL error", celError)
                    }
                }
                section("Event") {
                    row("Time", mismatch.timestamp.formatted(date: .abbreviated, time: .standard))
                    row("Operation", mismatch.operation)
                    row("Access", mismatch.accessKind)
                    row("Path", mismatch.path)
                    if let secondaryPath = mismatch.secondaryPath {
                        row("Second path", secondaryPath)
                    }
                    row("Process", mismatch.processPath)
                    row("Signature", mismatch.processSignature)
                    row("Responsible process", mismatch.responsibleProcessPath)
                    row("Responsible signature", mismatch.responsibleProcessSignature)
                }
                section("CEL rule") {
                    if let appliesSource = mismatch.celAppliesSource {
                        codeBlock("Applies when", appliesSource)
                    }
                    if let evaluationSource = mismatch.celEvaluationSource {
                        codeBlock("Decision", evaluationSource)
                    } else {
                        Text("This rule could not be compiled for the new engine. See \"Rules that could not be compared\" for the reason.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                originalRuleSection
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    private var originalRuleSection: some View {
        if let rule {
            section("Original rule (\(mismatch.ruleSource))") {
                row("Protected path", rule.protectedPathPrefix)
                row("Allowed processes", list(rule.allowedProcessPaths))
                row("Allowed signatures", list(rule.allowedSignatures.map(signatureText)))
                row("Allowed ancestors", list(rule.allowedAncestorProcessPaths))
                row("Allowed ancestor signatures", list(rule.allowedAncestorSignatures.map(signatureText)))
                row("Authorized signatures", list(rule.authorizedSignatures.map(signatureText)))
                row("Responsible process checks", list(rule.responsibleProcessChecks.map(signatureText)))
                row("Writes only", rule.enforceOnWriteOnly ? "Yes" : "No")
                row("Requires valid signing", rule.requireValidSigning ? "Yes" : "No")
                row("Requires authorization", rule.requiresAuthorization ? "Yes" : "No")
            }
        } else {
            Text("The original rule is not in the rules this app has loaded. Only the CEL source is available.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    private func signatureText(_ signature: ProcessSignature) -> String {
        "\(signature.teamID):\(signature.signingID)"
    }

    private func list(_ items: [String]) -> String {
        items.isEmpty ? "None" : items.joined(separator: "\n")
    }

    private func section(_ title: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.headline)
            content()
        }
    }

    private func row(_ label: String, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .foregroundStyle(.secondary)
                .frame(width: 160, alignment: .leading)
            Text(text)
                .font(.body.monospaced())
                .textSelection(.enabled)
            Spacer(minLength: 0)
        }
    }

    private func codeBlock(_ label: String, _ source: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .foregroundStyle(.secondary)
            Text(source)
                .font(.body.monospaced())
                .textSelection(.enabled)
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(NSColor.textBackgroundColor).opacity(0.5))
                .clipShape(RoundedRectangle(cornerRadius: 6))
        }
    }
}
