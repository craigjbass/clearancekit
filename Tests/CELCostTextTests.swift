//
//  CELCostTextTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL cost text")
struct CELCostTextTests {
    private static let locale = Locale(identifier: "en_US")

    @Test("a cost with no per-ancestor part shows only the fixed cost")
    func fixedCostOnly() {
        let text = CELCostText.line(for: CELCost(fixed: 12, perAncestor: 0), locale: Self.locale)
        #expect(text == "Cost: 12 of 10,000")
    }

    @Test("a cost with a per-ancestor part shows both parts")
    func fixedAndPerAncestorCost() {
        let text = CELCostText.line(for: CELCost(fixed: 1234, perAncestor: 56), locale: Self.locale)
        #expect(text == "Cost: 1,234 of 10,000, plus 56 of 1,000 for each ancestor")
    }
}
