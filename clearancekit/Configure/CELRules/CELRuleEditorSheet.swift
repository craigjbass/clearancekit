//
//  CELRuleEditorSheet.swift
//  clearancekit
//
//  Shows the CEL rule editor for one session and saves the rule through CELRuleStore.
//

import SwiftUI

extension CELRuleEditorSession {
    static func opening(_ definition: CELRuleDefinition, as target: CELRuleEditTarget) -> Result<CELRuleEditorSession, CELRuleJSONError> {
        CELRuleEditorDocument.split(definition).map { CELRuleEditorSession(target: target, document: $0) }
    }
}

struct CELRuleEditorSheet: View {
    @EnvironmentObject private var celRuleStore: CELRuleStore
    @StateObject private var saveGate = WriteInProgressGate()
    @State private var writeError: Error? = nil
    let session: CELRuleEditorSession
    let onFinish: () -> Void

    var body: some View {
        CELRuleJSONEditorView(session: session, isSaving: saveGate.isWriting) { definition in
            save(definition)
        } onCancel: {
            onFinish()
        }
        .celRuleWriteFailureAlert($writeError)
    }

    private func save(_ definition: CELRuleDefinition) {
        Task {
            await saveGate.run {
                do {
                    try await celRuleStore.save(definition, mode: session.target.saveMode)
                    onFinish()
                } catch {
                    if !BiometricAuth.isUserCancellation(error) { writeError = error }
                }
            }
        }
    }
}

extension View {
    func celRuleWriteFailureAlert(_ failure: Binding<Error?>) -> some View {
        alert(CELRuleSaveFailure.alertTitle(for: failure.wrappedValue), isPresented: Binding(
            get: { failure.wrappedValue != nil },
            set: { if !$0 { failure.wrappedValue = nil } }
        )) {
            Button("OK") { failure.wrappedValue = nil }
        } message: {
            if let shownFailure = failure.wrappedValue {
                Text(shownFailure.localizedDescription)
            }
        }
    }
}
