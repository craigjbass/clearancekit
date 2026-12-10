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
        let webKitAllowingRules = safariPreset.rules.filter { allowRisk(for: $0) == .webKitService }

        #expect(webKitAllowingRules.isEmpty)
    }
}
