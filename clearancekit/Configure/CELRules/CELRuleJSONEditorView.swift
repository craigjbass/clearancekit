//
//  CELRuleJSONEditorView.swift
//  clearancekit
//

import SwiftUI
import AppKit

struct CELRuleJSONEditorView: View {
    let mode: CELRuleSaveMode
    let isSaving: Bool
    let onSave: (CELRuleDefinition) -> Void
    let onCancel: () -> Void

    @State private var editorState: CELRuleJSONEditorState
    @StateObject private var riskGate = AllowRiskGate()

    init(session: CELRuleEditorSession, isSaving: Bool, onSave: @escaping (CELRuleDefinition) -> Void, onCancel: @escaping () -> Void) {
        self.mode = session.target.saveMode
        self.isSaving = isSaving
        self.onSave = onSave
        self.onCancel = onCancel
        self._editorState = State(initialValue: CELRuleJSONEditorState(document: session.document, target: session.target))
    }

    private var title: String {
        switch mode {
        case .add: return "New CEL Rule"
        case .update: return "Edit CEL Rule"
        }
    }

    private enum CheckResultStyle {
        static let pendingOpacity = 0.5
        static let currentOpacity = 1.0
    }

    private var displayedCheck: CELRuleEditorCheck? {
        editorState.lastPassedCheck
    }

    private var checkResultOpacity: Double {
        editorState.checkState == .notChecked ? CheckResultStyle.pendingOpacity : CheckResultStyle.currentOpacity
    }

    private var failedCheck: CELRuleEditorCheckFailure? {
        guard case .failed(let failure) = editorState.checkState else { return nil }
        return failure
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title)
                .font(.headline)
                .padding()
            Divider()
            VStack(alignment: .leading, spacing: 12) {
                metadataSection
                    .layoutPriority(1)
                appliesWhenSection
                evaluateSection
                    .layoutPriority(1)
                cacheabilityNote
            }
            .padding()
            Divider()
            buttonRow
                .padding()
                .allowRiskConfirmation(riskGate)
        }
        .frame(minWidth: 900, maxWidth: .infinity, minHeight: 760, maxHeight: .infinity)
        .task(id: editorState.document) {
            // Cancellation is the designed outcome: a newer change restarts this task, and the newer task runs the check.
            try? await Task.sleep(for: CELRuleJSONEditorState.liveCheckDelay)
            guard !Task.isCancelled else { return }
            editorState.check()
        }
    }

    // MARK: - Areas

    private var metadataSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            areaTitle("Rule JSON")
            codeEditor(for: .metadata, language: .json)
                .frame(minHeight: 180)
            mitreLines
            failureMessage(for: .metadata)
            testReportLines
        }
    }

    private var appliesWhenSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            areaTitle("Applies when (CEL, optional)")
            codeEditor(for: .appliesWhen, language: .cel)
                .frame(minHeight: 80)
            if let cost = displayedCheck?.appliesWhenCost {
                costLine(cost)
            }
            failureMessage(for: .appliesWhen)
        }
    }

    private var evaluateSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            areaTitle("Evaluate (CEL)")
            codeEditor(for: .evaluate, language: .cel)
                .frame(minHeight: 160)
            if let cost = displayedCheck?.evaluateCost {
                costLine(cost)
            }
            failureMessage(for: .evaluate)
        }
    }

    private func areaTitle(_ text: String) -> some View {
        Text(text)
            .font(.subheadline)
            .fontWeight(.semibold)
    }

    private func codeEditor(for area: CELRuleEditorArea, language: CELCodeEditorLanguage) -> some View {
        CELCodeEditor(text: textBinding(for: area), language: language, errorMark: errorMark(for: area))
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color(NSColor.separatorColor)))
    }

    private func textBinding(for area: CELRuleEditorArea) -> Binding<String> {
        Binding(
            get: { editorState.document.text(of: area) },
            set: { editorState.replace(area, with: $0) }
        )
    }

    private func errorMark(for area: CELRuleEditorArea) -> CELCodeEditorErrorMark? {
        guard let location = errorLocation, location.area == area else { return nil }
        return CELCodeEditorErrorMark.of(location, in: editorState.document)
    }

    private var errorLocation: CELRuleEditorErrorLocation? {
        if let failure = failedCheck { return failure.location }
        return displayedCheck?.failedTestReports.first?.location
    }

    private func costLine(_ cost: CELCost) -> some View {
        Text(CELCostText.line(for: cost, locale: .autoupdatingCurrent))
            .font(.caption)
            .foregroundStyle(.secondary)
            .opacity(checkResultOpacity)
    }

    // MARK: - Check results

    @ViewBuilder
    private var mitreLines: some View {
        if let check = displayedCheck {
            ForEach(Array(MITRETechniqueLine.lines(for: check.definition.mitreTechniqueIDs).enumerated()), id: \.offset) { _, line in
                MITRETechniqueLineView(line: line)
                    .opacity(checkResultOpacity)
            }
        }
    }

    @ViewBuilder
    private var testReportLines: some View {
        if let check = displayedCheck {
            testReportContent(check)
                .opacity(checkResultOpacity)
        }
    }

    private func testReportContent(_ check: CELRuleEditorCheck) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            passedTestsSummary(check)
            ForEach(check.failedTestReports, id: \.index) { report in
                failedTestLine(report)
            }
        }
    }

    @ViewBuilder
    private func passedTestsSummary(_ check: CELRuleEditorCheck) -> some View {
        if check.failedTestReports.isEmpty, !check.testReports.isEmpty {
            Label(CELRuleJSONErrorText.passedTestsLine(count: check.testReports.count), systemImage: "checkmark.circle")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func failedTestLine(_ report: CELRuleEditorTestReport) -> some View {
        if let line = CELRuleJSONErrorText.testReportLine(for: report) {
            Label {
                Text(line)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "xmark.octagon.fill")
            }
            .foregroundStyle(.red)
        }
    }

    @ViewBuilder
    private func failureMessage(for area: CELRuleEditorArea) -> some View {
        if let failure = failedCheck, failure.location.area == area {
            HStack(alignment: .firstTextBaseline) {
                Label {
                    Text(failure.message)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "xmark.octagon.fill")
                }
                .foregroundStyle(.red)
                if failure.canMoveCELFields {
                    Spacer()
                    Button("Move to CEL editors") { editorState.moveCELFieldsOutOfMetadata() }
                }
            }
        }
    }

    @ViewBuilder
    private var cacheabilityNote: some View {
        switch displayedCheck?.cacheabilityHint {
        case .notCacheableForSomeProcesses:
            Label(
                "This rule checks the responsible process or process ancestors. For processes that reach those checks, ClearanceKit checks every file access instead of letting macOS remember the answer.",
                systemImage: "info.circle"
            )
            .foregroundStyle(.secondary)
            .opacity(checkResultOpacity)
            .fixedSize(horizontal: false, vertical: true)
        case .alwaysCacheable, nil:
            EmptyView()
        }
    }

    // MARK: - Buttons

    private var buttonRow: some View {
        HStack {
            Button("Cancel", action: onCancel)
            Spacer()
            checkStatus
            Button("Copy JSON") { copyJSON() }
                .disabled(editorState.copyableJSON == nil)
            Button("Save") {
                guard let definition = editorState.checkForSave() else { return }
                riskGate.submit(RiskReviewItem.items(for: [definition])) {
                    onSave(definition)
                }
            }
            .disabled(editorState.definitionToSave == nil || isSaving)
            .buttonStyle(.borderedProminent)
        }
    }

    @ViewBuilder
    private var checkStatus: some View {
        switch editorState.checkState {
        case .notChecked:
            Label("Checking the rule…", systemImage: "clock")
                .foregroundStyle(.secondary)
        case .passed where editorState.definitionToSave == nil:
            Label("Fix the failed test cases to save the rule.", systemImage: "xmark.octagon.fill")
                .foregroundStyle(.red)
        case .passed:
            Label("The rule is valid.", systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        case .failed:
            Label("Fix the error to save the rule.", systemImage: "xmark.octagon.fill")
                .foregroundStyle(.red)
        }
    }

    private func copyJSON() {
        guard let json = editorState.copyableJSON else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(json, forType: .string)
    }
}

private struct MITRETechniqueLineView: View {
    let line: MITRETechniqueLine

    private var text: String {
        guard let name = line.name else { return line.identifier }
        return "\(line.identifier) \(name)"
    }

    private var warningText: String? {
        switch line.warning {
        case .unknown: return "Not an ATT&CK Enterprise technique ID"
        case .deprecated: return "Deprecated in ATT&CK"
        case .revoked: return "Revoked in ATT&CK"
        case nil: return nil
        }
    }

    var body: some View {
        HStack(spacing: 6) {
            Text(text)
                .font(.caption)
            if let warningText {
                Label(warningText, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
    }
}
