//
//  AppPresetTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("App presets")
struct AppPresetTests {
    // AR-48: the shipped preset rule IDs, pinned once. A rule ID never changes
    // after the rule ships, because the stored user rule keeps the same ID.
    private static let shippedPresetRuleIDs: [String] = [
        "A1B2C3D4-0002-0001-0001-000000000001",
        "A1B2C3D4-0001-0001-0001-000000000001",
        "A1B2C3D4-0001-0001-0001-000000000002",
        "A1B2C3D4-0001-0001-0001-000000000003",
        "B0267342-C6B1-4348-8412-C188DF765752",
        "A1B2C3D4-0003-0001-0001-000000000001",
        "A1B2C3D4-0003-0001-0001-000000000002",
        "A1B2C3D4-0003-0001-0001-000000000003",
        "A1B2C3D4-0004-0001-0001-000000000001",
        "A1B2C3D4-0004-0001-0001-000000000002",
        "A1B2C3D4-0005-0001-0001-000000000002",
        "A1B2C3D4-0005-0001-0001-000000000003",
        "A1B2C3D4-0007-0001-0001-000000000001",
        "DC713D06-077B-4243-A3C7-B713AD724E47",
        "CBAA6EE3-009A-4969-B516-892162682F74",
        "5E43F67E-2DB2-40EF-9AF8-E542193CECFC",
        "74F63DEF-A0A2-4C4A-AC7B-A5B47ADAA88A",
        "A181F1A5-B68C-4E0F-827F-61155A15CE98",
        "D8D8D470-643F-41F3-8BF0-00D390002311",
        "2E8546E3-C08A-4877-986D-3E676A4B96F3",
        "DF5BFEFE-4CE8-4FFF-BD16-000F3EEA1618",
        "09627815-1A42-4ABD-968E-F2AE94745282",
        "AEB805E5-F1F5-4717-B0E5-42FA599FCDB6",
        "4B6583B8-A7A0-4C7B-A3F2-7B6AB1D4DD7B",
        "640EEB1F-E28A-464B-961C-82D21CD9BD22",
        "8472F3F9-521D-48F2-9E0F-171B1FD8CF54",
        "63555107-DFE5-4A2F-8CA9-8115D3B8DF64",
        "9D7FB36C-2F6A-4612-B9C0-6AA92E7F3215",
        "19B1892A-245D-4EB1-A283-B68AA5501049",
        "44D409E4-E140-4659-BA66-CF1F2481B8A8",
        "C3FF2E82-40D3-4A45-9E5D-A87B7BD4283C",
        "D94B5E1E-C467-4AC9-9EB7-9AEFB7020749",
        "B9502AA4-0578-467A-B505-1A972B9749C7",
        "E1FE1B25-EAB5-4C97-8C7F-F9EAC8A59225",
        "6362F2C6-AEC7-4803-861C-9E6199A45B55",
        "8C044D2E-CE3B-473D-9D75-DEE2A6B24B21",
        "5F0E370E-FE19-4531-8958-DC39D2CEACA9",
        "EFDA6E88-A410-42FF-AFBE-766D408E9253",
        "D7917924-5B84-472B-B45D-15C3FC2F727D",
        "7D2D7879-5F65-4CE1-9556-CDC2EE9DFD43",
        "C3AF22BA-6377-47B6-AB6E-56C015D821CE",
        "265DAC18-97D3-4637-B669-B767DBEC4FCF",
        "B878A528-7415-494C-AA5B-A6553C6ABC56",
        "2A17D6B5-1820-4FEE-B080-8564D6D85760",
        "7F541614-31BF-4525-803F-794C578771E5",
        "6D58827A-3B16-420A-82E9-47E84427C44A",
        "395A05E6-8973-455E-B1BA-C320AE1F43DA",
        "A8B38897-26F0-40CB-901C-F7EF765213C8",
    ]

    private static func preset(with rules: [CELRuleDefinition]) -> AppPreset {
        AppPreset(id: "test-preset", appName: "Test", description: "", rules: rules)
    }

    private static func definition(evaluation: String = "DENY") -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(uuidString: "61B38AF8-1244-4876-8917-55DC1BFF0B3D")!,
            title: "/Users/*/Secrets",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Users/*/Secrets",
            appliesCondition: nil,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    @Test("edited copy has drifted")
    func editedCopyHasDrifted() {
        let shipped = Self.definition()
        let edited = Self.definition(evaluation: #"process.signature in ["TEAM1:com.example.a"] ? ALLOW : (DENY)"#)

        #expect(Self.preset(with: [shipped]).hasDrifted(in: [edited]))
    }

    @Test("identical copy has not drifted")
    func identicalCopyHasNotDrifted() {
        let shipped = Self.definition()

        #expect(!Self.preset(with: [shipped]).hasDrifted(in: [shipped]))
        #expect(Self.preset(with: [shipped]).enabledState(in: [shipped]) == .enabled)
    }

    @Test("a preset with no copy is turned off and has not drifted")
    func presetWithNoCopyIsOff() {
        let shipped = Self.definition()

        #expect(Self.preset(with: [shipped]).enabledState(in: []) == .disabled)
        #expect(!Self.preset(with: [shipped]).hasDrifted(in: []))
    }

    @Test("builtInPresets come from the generated catalog")
    func builtInPresetsComeFromTheGeneratedCatalog() {
        #expect(builtInPresets.map(\.id) == [
            "notes-data-protection",
            "safari-data-protection",
            "mail-data-protection",
            "contacts-data-protection",
            "calendar-data-protection",
            "messages-data-protection",
            "mullvad-vpn-data-protection",
            "hey-data-protection",
            "discord-data-protection",
            "signal-data-protection",
            "chrome-data-protection",
            "slack-data-protection",
            "firefox-data-protection",
            "docker-data-protection",
            "1password8-data-protection",
            "1password7-data-protection",
            "ssh-keys-protection",
            "launch-item-write-protection",
            "cron-write-protection",
            "password-hash-protection",
            "keychain-write-protection",
            "spotlight-importer-protection",
            "audio-plugin-write-protection",
            "in-memory-code-loading-protection",
            "aws-credential-protection",
            "ssh-config-write-protection",
        ])
        #expect(builtInPresets.flatMap(\.rules).count == 48)
        #expect(builtInPresets.flatMap(\.rules) == builtInPresetCatalog.flatMap(\.rules))
    }

    @Test("every preset rule compiles")
    func everyPresetRuleCompiles() {
        for rule in builtInPresets.flatMap(\.rules) {
            guard case .success = CELRuleDefinitionCompiler.compile(rule, source: .user) else {
                Issue.record("\(rule.appliesPath) does not compile")
                continue
            }
        }
    }

    @Test("preset UUIDs are unchanged")
    func presetUUIDsAreUnchanged() {
        #expect(builtInPresets.flatMap(\.rules).map(\.id.uuidString) == Self.shippedPresetRuleIDs)
    }

    @Test("each preset rule keeps its path as the title")
    func presetRulesKeepTheirTitleAndPath() {
        for rule in builtInPresets.flatMap(\.rules) {
            #expect(rule.title == rule.appliesPath)
        }
    }
}
