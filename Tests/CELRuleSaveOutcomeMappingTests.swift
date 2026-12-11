//
//  CELRuleSaveOutcomeMappingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule save outcome mapping")
struct CELRuleSaveOutcomeMappingTests {

    @Test("a saved rule maps to saved")
    func savedMapsToSaved() {
        let outcome = CELRuleSaveOutcome(saveResult: .saved)

        #expect(outcome.kind == .saved)
        #expect(outcome.field == nil)
        #expect(outcome.errorText == nil)
    }

    @Test("a duplicate ID maps to duplicateID")
    func duplicateIDMapsToDuplicateID() {
        #expect(CELRuleSaveOutcome(saveResult: .duplicateID).kind == .duplicateID)
    }

    @Test("a reserved rule ID maps to reservedRuleID")
    func reservedRuleIDMapsToReservedRuleID() {
        let outcome = CELRuleSaveOutcome(saveResult: .reservedRuleID)

        #expect(outcome.kind == .reservedRuleID)
        #expect(outcome.field == nil)
        #expect(outcome.errorText == nil)
    }

    @Test("an unknown rule maps to ruleNotFound")
    func ruleNotFoundMapsToRuleNotFound() {
        #expect(CELRuleSaveOutcome(saveResult: .ruleNotFound).kind == .ruleNotFound)
    }

    @Test("an invalid path maps to a rejection of applies.path")
    func invalidPathNamesAppliesPath() {
        let outcome = CELRuleSaveOutcome(saveResult: .rejected(.invalidPath(.empty)))

        #expect(outcome.kind == .rejected)
        #expect(outcome.field == "applies.path")
        #expect(outcome.errorText == String(describing: PathPatternError.empty))
    }

    @Test("an applies condition error maps to a rejection of applies.when")
    func appliesConditionNamesAppliesWhen() {
        let error = CELError.sourceTooLong(limit: CELLexer.maximumSourceLength)
        let outcome = CELRuleSaveOutcome(saveResult: .rejected(.appliesCondition(error)))

        #expect(outcome.kind == .rejected)
        #expect(outcome.field == "applies.when")
        #expect(outcome.errorText == String(describing: error))
    }

    @Test("an evaluation error maps to a rejection of evaluate")
    func evaluationNamesEvaluate() {
        let error = CELError.sourceTooLong(limit: CELLexer.maximumSourceLength)
        let outcome = CELRuleSaveOutcome(saveResult: .rejected(.evaluation(error)))

        #expect(outcome.kind == .rejected)
        #expect(outcome.field == "evaluate")
        #expect(outcome.errorText == String(describing: error))
    }

    @Test("an invalid session duration maps to a rejection of authorizationSessionSeconds")
    func invalidSessionDurationNamesSessionSeconds() {
        let outcome = CELRuleSaveOutcome(saveResult: .invalidAuthorizationSessionDuration)

        #expect(outcome.kind == .rejected)
        #expect(outcome.field == "authorizationSessionSeconds")
        #expect(outcome.errorText?.isEmpty == false)
    }

    @Test("an empty title maps to a rejection of title")
    func emptyTitleNamesTitle() {
        let outcome = CELRuleSaveOutcome(saveResult: .emptyTitle)

        #expect(outcome.kind == .rejected)
        #expect(outcome.field == "title")
        #expect(outcome.errorText == "the title is empty")
    }

    @Test("a saved outcome does not throw in the app")
    func savedOutcomeDoesNotThrow() throws {
        try CELRuleSaveOutcome(kind: .saved).requireSaved()
    }

    @Test("each outcome that opfilter did not apply throws its save failure in the app")
    func unappliedOutcomesThrowSaveFailures() {
        #expect(throws: CELRuleSaveFailure.duplicateID) { try CELRuleSaveOutcome(kind: .duplicateID).requireSaved() }
        #expect(throws: CELRuleSaveFailure.ruleNotFound) { try CELRuleSaveOutcome(kind: .ruleNotFound).requireSaved() }
        #expect(throws: CELRuleSaveFailure.invalidPayload) { try CELRuleSaveOutcome(kind: .invalidPayload).requireSaved() }
        #expect(throws: CELRuleSaveFailure.notConfigured) { try CELRuleSaveOutcome(kind: .notConfigured).requireSaved() }
        #expect(throws: CELRuleSaveFailure.reservedRuleID) { try CELRuleSaveOutcome(kind: .reservedRuleID).requireSaved() }
    }

    @Test("a rejection throws the field and the message in the app")
    func rejectionThrowsFieldAndMessage() {
        let outcome = CELRuleSaveOutcome(kind: .rejected, field: "evaluate", errorText: "bad")

        #expect(throws: CELRuleSaveFailure.rejected(field: "evaluate", message: "bad")) { try outcome.requireSaved() }
    }

    @Test("a rejection without a field is a transport failure in the app")
    func rejectionWithoutFieldIsTransportFailure() {
        let outcome = CELRuleSaveOutcome(kind: .rejected)

        #expect(throws: PolicyServiceError.transportFailure) { try outcome.requireSaved() }
    }
}
