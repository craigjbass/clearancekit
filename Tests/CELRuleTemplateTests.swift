//
//  CELRuleTemplateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule template")
struct CELRuleTemplateTests {
    @Test("the new rule template decodes with the given ID")
    func newRuleTemplateDecodesWithGivenID() throws {
        let id = UUID()

        let definition = try CELRuleJSONCodec.decode(CELRuleTemplate.newRuleJSON(id: id)).get()

        #expect(definition.id == id)
    }
}
