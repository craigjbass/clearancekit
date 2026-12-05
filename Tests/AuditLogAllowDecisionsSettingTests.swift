//
//  AuditLogAllowDecisionsSettingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("AuditLogAllowDecisionsSetting")
struct AuditLogAllowDecisionsSettingTests {
    @Test("allow decisions are omitted when neither the profile nor the user sets them")
    func defaultIsOmitted() {
        let setting = AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .omitted)

        #expect(setting.effectiveAllowDecisions == .omitted)
        #expect(setting.control == .user)
    }

    @Test("the user setting applies when the profile does not set the value")
    func userSettingAppliesWithoutProfile() {
        let setting = AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .logged)

        #expect(setting.effectiveAllowDecisions == .logged)
    }

    @Test("the profile value overrides the user setting")
    func profileOverridesUser() {
        let setting = AuditLogAllowDecisionsSetting(managedAllowDecisions: .omitted, userAllowDecisions: .logged)

        #expect(setting.effectiveAllowDecisions == .omitted)
        #expect(setting.control == .profile)
    }
}

@Suite("Audit log allow decisions wire encoding")
struct AuditLogAllowDecisionsEncodingTests {
    private func encoded<Value: Encodable>(_ value: Value) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return String(data: try! encoder.encode(value), encoding: .utf8)!
    }

    @Test("setting with a profile value encodes both values as strings")
    func settingWithProfileValue() {
        let setting = AuditLogAllowDecisionsSetting(managedAllowDecisions: .logged, userAllowDecisions: .omitted)

        #expect(encoded(setting) == #"{"managedAllowDecisions":"logged","userAllowDecisions":"omitted"}"#)
    }

    @Test("setting without a profile value leaves out the managed key")
    func settingWithoutProfileValue() {
        let setting = AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .omitted)

        #expect(encoded(setting) == #"{"userAllowDecisions":"omitted"}"#)
    }

    @Test("setting without the managed key decodes with no profile value")
    func settingDecodesWithoutManagedKey() throws {
        let json = Data(#"{"userAllowDecisions":"logged"}"#.utf8)

        let setting = try JSONDecoder().decode(AuditLogAllowDecisionsSetting.self, from: json)

        #expect(setting == AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .logged))
    }

    @Test("change request and outcome encode as strings")
    func changeRequestAndOutcomeEncodeAsStrings() {
        #expect(encoded([AuditLogAllowDecisions.logged, .omitted]) == #"["logged","omitted"]"#)
        #expect(encoded([AuditLogAllowDecisionsChangeOutcome.applied, .serviceNotConfigured, .malformedRequest]) == #"["applied","serviceNotConfigured","malformedRequest"]"#)
    }
}
