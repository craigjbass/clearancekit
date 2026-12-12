//
//  PresetResponsibleProcessTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("Preset WebKit signatures")
struct PresetResponsibleProcessTests {
    @Test("Safari preset allows no WebKit service without a responsible process check")
    func safariPresetListsNoWebKitSignature() {
        let safariRules = builtInPresets.filter { $0.id == "safari-data-protection" }.flatMap(\.rules)
        let webKitAllowingRules = safariRules.filter { allowRisk(for: $0) == .webKitService }

        #expect(!safariRules.isEmpty)
        #expect(webKitAllowingRules.isEmpty)
    }
}
