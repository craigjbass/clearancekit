//
//  CELRuleTemplateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule template")
struct CELRuleTemplateTests {
    @Test("the new rule template keeps the given ID")
    func newRuleTemplateKeepsGivenID() {
        let id = UUID()

        let definition = CELRuleTemplate.newRuleDefinition(id: id)

        #expect(definition.id == id)
    }

    @Test("the new rule template compiles")
    func newRuleTemplateCompiles() {
        let definition = CELRuleTemplate.newRuleDefinition(id: UUID())

        let outcome = CELRuleDefinitionCompiler.compile(definition, source: .user)

        guard case .success = outcome else {
            Issue.record("the template failed to compile: \(outcome)")
            return
        }
    }
}
