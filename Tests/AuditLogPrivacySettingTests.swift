//
//  AuditLogPrivacySettingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("AuditLogPrivacySetting")
struct AuditLogPrivacySettingTests {
    @Test("sensitive fields are redacted when neither the profile nor the user sets them")
    func defaultIsRedacted() {
        let setting = AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .redacted)

        #expect(setting.effectiveSensitiveFields == .redacted)
        #expect(setting.control == .user)
    }

    @Test("the user setting applies when the profile does not set the value")
    func userSettingAppliesWithoutProfile() {
        let setting = AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .visible)

        #expect(setting.effectiveSensitiveFields == .visible)
    }

    @Test("the profile value overrides the user setting")
    func profileOverridesUser() {
        let setting = AuditLogPrivacySetting(managedSensitiveFields: .redacted, userSensitiveFields: .visible)

        #expect(setting.effectiveSensitiveFields == .redacted)
        #expect(setting.control == .profile)
    }
}

@Suite("Audit log privacy wire encoding")
struct AuditLogPrivacyEncodingTests {
    private func encoded<Value: Encodable>(_ value: Value) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return String(data: try! encoder.encode(value), encoding: .utf8)!
    }

    @Test("setting with a profile value encodes both values as strings")
    func settingWithProfileValue() {
        let setting = AuditLogPrivacySetting(managedSensitiveFields: .visible, userSensitiveFields: .redacted)

        #expect(encoded(setting) == #"{"managedSensitiveFields":"visible","userSensitiveFields":"redacted"}"#)
    }

    @Test("setting without a profile value leaves out the managed key")
    func settingWithoutProfileValue() {
        let setting = AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .redacted)

        #expect(encoded(setting) == #"{"userSensitiveFields":"redacted"}"#)
    }

    @Test("setting without the managed key decodes with no profile value")
    func settingDecodesWithoutManagedKey() throws {
        let json = Data(#"{"userSensitiveFields":"visible"}"#.utf8)

        let setting = try JSONDecoder().decode(AuditLogPrivacySetting.self, from: json)

        #expect(setting == AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .visible))
    }

    @Test("change request and outcome encode as strings")
    func changeRequestAndOutcomeEncodeAsStrings() {
        #expect(encoded([AuditLogSensitiveFields.visible, .redacted]) == #"["visible","redacted"]"#)
        #expect(encoded([AuditLogPrivacyChangeOutcome.applied, .serviceNotConfigured, .malformedRequest]) == #"["applied","serviceNotConfigured","malformedRequest"]"#)
    }
}
