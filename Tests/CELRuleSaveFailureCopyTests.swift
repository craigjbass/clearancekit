//
//  CELRuleSaveFailureCopyTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule save failure copy")
struct CELRuleSaveFailureCopyTests {
    private struct FakeAuthenticationFailure: Error {}

    @Test("a rejected save names the field and the system extension's message")
    func rejectedSaveNamesFieldAndMessage() {
        let failure = CELRuleSaveFailure.rejected(field: "evaluate", message: "unknown name")

        #expect(failure.localizedDescription == "The system extension could not compile this rule, so it was not saved. evaluate: unknown name")
    }

    @Test("a reserved rule ID names the built-in rule")
    func reservedRuleIDNamesBuiltinRule() {
        #expect(CELRuleSaveFailure.reservedRuleID.localizedDescription == "This ID belongs to a built-in rule.")
    }

    @Test("every save failure has its own description")
    func everyFailureHasDescription() {
        let failures: [CELRuleSaveFailure] = [.duplicateID, .ruleNotFound, .invalidPayload, .notConfigured, .reservedRuleID, .rejected(field: "f", message: "m")]

        let descriptions = Set(failures.map(\.localizedDescription))

        #expect(descriptions.count == failures.count)
    }

    @Test("a save failure has its own alert title and other errors keep theirs")
    func alertTitles() {
        #expect(CELRuleSaveFailure.alertTitle(for: CELRuleSaveFailure.duplicateID) == "Rule Not Saved")
        #expect(CELRuleSaveFailure.alertTitle(for: PolicyServiceError.notConnected) == "Change Not Saved")
        #expect(CELRuleSaveFailure.alertTitle(for: FakeAuthenticationFailure()) == "Authentication Failed")
    }
}
