//
//  AppProtectionStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@MainActor
private final class FakeCELRuleService: CELRuleServiceProtocol {
    private(set) var removedRuleIDs: [UUID] = []

    func addCELRule(_ definition: CELRuleDefinition) async throws { Issue.record("turning a protection off adds no rule") }
    func updateCELRule(_ definition: CELRuleDefinition) async throws { Issue.record("turning a protection off updates no rule") }
    func removeCELRule(ruleID: UUID) async throws { removedRuleIDs.append(ruleID) }
    func setCELEngineDecides(_ enabled: Bool) async throws { Issue.record("AppProtectionStore does not change the CEL engine") }
}

@Suite("App protection store")
@MainActor
struct AppProtectionStoreTests {
    private static let storageKey = "AppProtections"

    private static let draft = FAARule(
        protectedPathPrefix: "/Users/*/Library/Containers/com.example.app",
        allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
    )

    private static let protection = AppProtection(
        id: UUID(uuidString: "7036AB94-50C1-44D1-9403-F7315717DD87")!,
        appName: "Example",
        appBundlePath: "/Applications/Example.app",
        bundleID: "com.example.app",
        ruleIDs: [draft.id],
        isEnabled: true,
        snapshotRules: [draft]
    )

    private static func edited(_ definition: CELRuleDefinition) -> CELRuleDefinition {
        CELRuleDefinition(
            id: definition.id,
            title: definition.title,
            ruleDescription: definition.ruleDescription,
            mitreTechniqueIDs: definition.mitreTechniqueIDs,
            appliesPath: definition.appliesPath,
            appliesCondition: definition.appliesCondition,
            evaluation: CELAllowClause.allowingProcess(signature: ProcessSignature(teamID: "TEAM2", signingID: "com.example.other"), in: definition.evaluation),
            authorizationSessionDuration: definition.authorizationSessionDuration,
            doubleStarParentMatching: definition.doubleStarParentMatching,
            tests: definition.tests
        )
    }

    private struct Fixture {
        let service: FakeCELRuleService
        let protectionStore: AppProtectionStore
        let storage: UserDefaults
        let suiteName: String

        func removeStorage() {
            storage.removePersistentDomain(forName: suiteName)
        }
    }

    private func fixture(storedRules: [CELRuleDefinition]) throws -> Fixture {
        let suiteName = "AppProtectionStoreTests.\(UUID().uuidString)"
        let storage = try #require(UserDefaults(suiteName: suiteName))
        storage.set(try JSONEncoder().encode([Self.protection]), forKey: Self.storageKey)
        let service = FakeCELRuleService()
        let policyStore = PolicyStore(service: service, authenticate: { _ in })
        policyStore.receivedRuleList(PushedCELRuleList(userRules: storedRules, managedRules: [], compileFailures: [], usesDeprecatedFAAPolicyKey: false))
        let protectionStore = AppProtectionStore(
            policyStore: policyStore,
            xpcClient: XPCClient(),
            isConnected: { true },
            storage: storage,
            managedProtections: []
        )
        return Fixture(service: service, protectionStore: protectionStore, storage: storage, suiteName: suiteName)
    }

    @Test("turning off a protection with a rule changed in the rule editor removes the rule and keeps the draft")
    func turnOffWithChangedRuleRemovesRuleAndKeepsDraft() async throws {
        let changed = Self.edited(FAARuleTranslator.definition(for: Self.draft))
        let fixture = try fixture(storedRules: [changed])
        defer { fixture.removeStorage() }

        try await fixture.protectionStore.disable(Self.protection)

        #expect(fixture.service.removedRuleIDs == [Self.draft.id])
        let turnedOff = try #require(fixture.protectionStore.protections.first)
        #expect(!turnedOff.isEnabled)
        #expect(turnedOff.snapshotRules == [Self.draft])
    }

    @Test("turning off an unchanged protection removes its rules")
    func turnOffUnchangedProtectionRemovesRules() async throws {
        let fixture = try fixture(storedRules: [FAARuleTranslator.definition(for: Self.draft)])
        defer { fixture.removeStorage() }

        try await fixture.protectionStore.disable(Self.protection)

        #expect(fixture.service.removedRuleIDs == [Self.draft.id])
        #expect(fixture.protectionStore.protections.map(\.isEnabled) == [false])
    }
}
