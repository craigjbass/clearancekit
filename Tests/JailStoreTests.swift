//
//  JailStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakePolicyService

@MainActor
private final class FakePolicyService: PolicyServiceProtocol {
    private(set) var addedJailRules: [JailRule] = []
    private(set) var updatedJailRules: [JailRule] = []
    private(set) var removedJailRuleIDs: [UUID] = []
    private(set) var jailEnabledCalls: [Bool] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies `false`.
    var failure: PolicyServiceError?

    private func requireAccepted() throws {
        guard let failure else { return }
        throw failure
    }

    func addRule(_ rule: FAARule) async throws { Issue.record("FakePolicyService: unexpected addRule") }
    func updateRule(_ rule: FAARule) async throws { Issue.record("FakePolicyService: unexpected updateRule") }
    func removeRule(ruleID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeRule") }
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws { Issue.record("FakePolicyService: unexpected addAllowlistEntry") }
    func removeAllowlistEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeAllowlistEntry") }
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws { Issue.record("FakePolicyService: unexpected addAncestorAllowlistEntry") }
    func removeAncestorAllowlistEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeAncestorAllowlistEntry") }
    func addQuietListEntry(_ entry: QuietListEntry) async throws { Issue.record("FakePolicyService: unexpected addQuietListEntry") }
    func removeQuietListEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeQuietListEntry") }
    func addJailRule(_ rule: JailRule) async throws { try requireAccepted(); addedJailRules.append(rule) }
    func updateJailRule(_ rule: JailRule) async throws { try requireAccepted(); updatedJailRules.append(rule) }
    func removeJailRule(ruleID: UUID) async throws { try requireAccepted(); removedJailRuleIDs.append(ruleID) }
    func setJailEnabled(_ enabled: Bool) async throws { try requireAccepted(); jailEnabledCalls.append(enabled) }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { Issue.record("FakePolicyService: unexpected saveBundleUpdaterSignatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { Issue.record("FakePolicyService: unexpected saveUserDisabledBaselineSigningIDs") }
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws { Issue.record("FakePolicyService: unexpected setAuditLogSensitiveFields") }
}

// MARK: - Auth helpers

private let approvedAuth: Authenticate = { _ in }

// MARK: - Helpers

private func makeJailRule(name: String = "Test Jail") -> JailRule {
    JailRule(
        name: name,
        jailedSignature: ProcessSignature(teamID: "TEAM1", signingID: "com.example.app"),
        allowedPathPrefixes: ["/tmp"]
    )
}

// MARK: - JailStoreTests

@Suite("JailStore")
@MainActor
struct JailStoreTests {

    // MARK: - isEnabled

    @Test("isEnabled defaults to false")
    func isEnabledDefaultsFalse() {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)

        #expect(store.isEnabled == false)
    }

    @Test("receivedJailEnabled updates isEnabled")
    func receivedJailEnabledUpdatesState() {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)

        store.receivedJailEnabled(true)

        #expect(store.isEnabled == true)
    }

    @Test("setEnabled forwards to service and leaves isEnabled unchanged until the push")
    func setEnabledForwardsAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)

        try await store.setEnabled(true)

        #expect(store.isEnabled == false)
        #expect(service.jailEnabledCalls == [true])

        store.receivedJailEnabled(true)

        #expect(store.isEnabled == true)
    }

    @Test("setEnabled to false forwards to service and leaves isEnabled unchanged until the push")
    func setEnabledFalseForwards() async throws {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)
        store.receivedJailEnabled(true)

        try await store.setEnabled(false)

        #expect(store.isEnabled == true)
        #expect(service.jailEnabledCalls == [false])
    }

    // MARK: - Existing behaviour

    @Test("add forwards rule to service and leaves userRules unchanged until the push")
    func addForwardsRuleAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)
        let rule = makeJailRule()

        try await store.add(rule)

        #expect(store.userRules.isEmpty)
        #expect(service.addedJailRules == [rule])

        store.receivedUserRules([rule])

        #expect(store.userRules == [rule])
    }

    @Test("add throws and leaves userRules unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = JailStore(service: service, authenticate: approvedAuth)
        let existing = makeJailRule(name: "Existing")
        store.receivedUserRules([existing])

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(makeJailRule(name: "New"))
        }

        #expect(store.userRules == [existing])
        #expect(service.addedJailRules.isEmpty)
    }

    @Test("remove forwards ID to service and leaves userRules unchanged until the push")
    func removeForwardsIDAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)
        let rule = makeJailRule()
        store.receivedUserRules([rule])

        try await store.remove(rule)

        #expect(store.userRules == [rule])
        #expect(service.removedJailRuleIDs == [rule.id])
    }

    @Test("allowPath forwards the rule with the added path and leaves userRules unchanged")
    func allowPathForwardsPath() async throws {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)
        let rule = makeJailRule()
        store.receivedUserRules([rule])

        try await store.allowPath("/var/data", inRule: rule.id)

        #expect(service.updatedJailRules.map(\.allowedPathPrefixes) == [["/tmp", "/var/data"]])
        #expect(store.userRules == [rule])
    }

    @Test("importRules forwards each new rule and leaves userRules unchanged")
    func importRulesForwardsNewRules() async throws {
        let service = FakePolicyService()
        let store = JailStore(service: service, authenticate: approvedAuth)
        let existing = makeJailRule(name: "Existing")
        store.receivedUserRules([existing])
        let new = makeJailRule(name: "New")

        let count = try await store.importRules([existing, new])

        #expect(count == 1)
        #expect(service.addedJailRules.map(\.id) == [new.id])
        #expect(store.userRules == [existing])
    }

    // MARK: - push state

    @Test("user jail rules wait for the first push")
    func userRulesAwaitFirstPush() {
        let store = JailStore(service: FakePolicyService(), authenticate: approvedAuth)

        #expect(store.userRulesPushState == .awaitingFirstPush)
    }

    @Test("an empty user jail rules push counts as received")
    func emptyUserRulesPushIsReceived() {
        let store = JailStore(service: FakePolicyService(), authenticate: approvedAuth)

        store.receivedUserRules([])

        #expect(store.userRulesPushState == .received)
    }
}
