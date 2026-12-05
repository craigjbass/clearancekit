//
//  PolicyStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakePolicyService

@MainActor
private final class FakePolicyService: PolicyServiceProtocol {
    private(set) var addedRules: [FAARule] = []
    private(set) var updatedRules: [FAARule] = []
    private(set) var removedRuleIDs: [UUID] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies `false`.
    var failure: PolicyServiceError?

    private func requireAccepted() throws {
        guard let failure else { return }
        throw failure
    }

    func addRule(_ rule: FAARule) async throws { try requireAccepted(); addedRules.append(rule) }
    func updateRule(_ rule: FAARule) async throws { try requireAccepted(); updatedRules.append(rule) }
    func removeRule(ruleID: UUID) async throws { try requireAccepted(); removedRuleIDs.append(ruleID) }
    func addAllowlistEntry(_ entry: AllowlistEntry) async throws { Issue.record("FakePolicyService: unexpected addAllowlistEntry") }
    func removeAllowlistEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeAllowlistEntry") }
    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws { Issue.record("FakePolicyService: unexpected addAncestorAllowlistEntry") }
    func removeAncestorAllowlistEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeAncestorAllowlistEntry") }
    func addQuietListEntry(_ entry: QuietListEntry) async throws { Issue.record("FakePolicyService: unexpected addQuietListEntry") }
    func removeQuietListEntry(entryID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeQuietListEntry") }
    func addJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected addJailRule") }
    func updateJailRule(_ rule: JailRule) async throws { Issue.record("FakePolicyService: unexpected updateJailRule") }
    func removeJailRule(ruleID: UUID) async throws { Issue.record("FakePolicyService: unexpected removeJailRule") }
    func setJailEnabled(_ enabled: Bool) async throws { Issue.record("FakePolicyService: unexpected setJailEnabled") }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws { Issue.record("FakePolicyService: unexpected saveBundleUpdaterSignatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws { Issue.record("FakePolicyService: unexpected saveUserDisabledBaselineSigningIDs") }
    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws { Issue.record("FakePolicyService: unexpected setAuditLogSensitiveFields") }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let approvedAuth: Authenticate = { _ in }
private let failingAuth: Authenticate = { _ in throw AuthError() }

// MARK: - Helpers

private func makeRule(path: String = "/protected/path") -> FAARule {
    FAARule(protectedPathPrefix: path)
}

// MARK: - PolicyStoreTests

@Suite("PolicyStore")
@MainActor
struct PolicyStoreTests {

    // MARK: add

    @Test("add forwards rule to service and leaves userRules unchanged until the push")
    func addForwardsRuleAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()

        try await store.add(rule)

        #expect(store.userRules.isEmpty)
        #expect(service.addedRules == [rule])

        store.receivedUserRules([rule])

        #expect(store.userRules == [rule])
    }

    @Test("add throws and leaves userRules unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let existing = makeRule(path: "/existing")
        store.receivedUserRules([existing])

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(makeRule(path: "/new"))
        }

        #expect(store.userRules == [existing])
        #expect(service.addedRules.isEmpty)
    }

    @Test("add does nothing when authentication fails")
    func addDoesNothingOnAuthFailure() async {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: failingAuth)
        let rule = makeRule()

        do {
            try await store.add(rule)
            Issue.record("Expected authentication error")
        } catch {}

        #expect(store.userRules.isEmpty)
        #expect(service.addedRules.isEmpty)
    }

    // MARK: update

    @Test("update forwards rule to service and leaves userRules unchanged until the push")
    func updateForwardsRuleAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])
        let updated = FAARule(id: rule.id, protectedPathPrefix: "/updated/path")

        let outcome = try await store.update(updated)

        #expect(outcome == .updated)
        #expect(store.userRules == [rule])
        #expect(service.updatedRules == [updated])

        store.receivedUserRules([updated])

        #expect(store.userRules == [updated])
    }

    @Test("update reports a rule that is not in userRules and sends nothing")
    func updateReportsUnknownRule() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        let outcome = try await store.update(makeRule())

        #expect(outcome == .ruleNotFound)
        #expect(store.userRules.isEmpty)
        #expect(service.updatedRules.isEmpty)
    }

    // MARK: remove

    @Test("remove forwards ID to service and leaves userRules unchanged until the push")
    func removeForwardsIDAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])

        try await store.remove(rule)

        #expect(store.userRules == [rule])
        #expect(service.removedRuleIDs == [rule.id])

        store.receivedUserRules([])

        #expect(store.userRules.isEmpty)
    }

    // MARK: allowProcess

    @Test("allowProcess forwards the rule with the added signature and leaves userRules unchanged")
    func allowProcessForwardsSignature() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])

        try await store.allowProcess(teamID: "TEAM1", signingID: "com.example.app", inRule: rule.id)

        let expectedSig = ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")
        #expect(service.updatedRules.map(\.allowedSignatures) == [[expectedSig]])
        #expect(store.userRules == [rule])
    }

    @Test("allowProcess uses appleTeamID when teamID is empty")
    func allowProcessUsesAppleTeamIDForEmptyTeamID() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])

        try await store.allowProcess(teamID: "", signingID: "com.apple.thing", inRule: rule.id)

        let expectedSig = ProcessSignature(teamID: appleTeamID, signingID: "com.apple.thing")
        #expect(service.updatedRules.map(\.allowedSignatures) == [[expectedSig]])
    }

    @Test("allowProcess uses wildcard signingID when signingID is empty")
    func allowProcessUsesWildcardSigningIDWhenEmpty() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])

        try await store.allowProcess(teamID: "TEAM1", signingID: "", inRule: rule.id)

        let expectedSig = ProcessSignature(teamID: "TEAM1", signingID: "*")
        #expect(service.updatedRules.map(\.allowedSignatures) == [[expectedSig]])
    }

    @Test("allowProcess does not add duplicate signatures")
    func allowProcessDoesNotAddDuplicateSignatures() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let sig = ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")
        let rule = FAARule(protectedPathPrefix: "/protected", allowedSignatures: [sig])
        store.receivedUserRules([rule])

        try await store.allowProcess(teamID: "TEAM1", signingID: "com.example.app", inRule: rule.id)

        #expect(service.updatedRules.map(\.allowedSignatures) == [[sig]])
    }

    // MARK: addAll

    @Test("addAll forwards each new rule in order and leaves userRules unchanged")
    func addAllForwardsNewRules() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rules = [makeRule(path: "/a"), makeRule(path: "/b")]

        try await store.addAll(rules, reason: "import")

        #expect(store.userRules.isEmpty)
        #expect(service.addedRules == rules)
    }

    @Test("addAll throws and leaves userRules unchanged when the service rejects the write")
    func addAllThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .notConnected
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        await #expect(throws: PolicyServiceError.notConnected) {
            try await store.addAll([makeRule(path: "/a"), makeRule(path: "/b")], reason: "import")
        }

        #expect(store.userRules.isEmpty)
        #expect(service.addedRules.isEmpty)
    }

    @Test("addAll skips rules already in userRules")
    func addAllSkipsDuplicates() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let existing = makeRule(path: "/existing")
        store.receivedUserRules([existing])

        let new = makeRule(path: "/new")

        try await store.addAll([existing, new], reason: "import")

        #expect(store.userRules == [existing])
        #expect(service.addedRules == [new])
    }

    @Test("addAll does nothing when all rules are already present")
    func addAllDoesNothingWhenAllPresent() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])

        try await store.addAll([rule], reason: "import")

        #expect(store.userRules.count == 1)
        #expect(service.addedRules.isEmpty)
    }

    // MARK: removeAll

    @Test("removeAll forwards each ID to service and leaves userRules unchanged")
    func removeAllForwards() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rules = [makeRule(path: "/a"), makeRule(path: "/b")]
        store.receivedUserRules(rules)

        try await store.removeAll(rules, reason: "clear")

        #expect(store.userRules == rules)
        #expect(service.removedRuleIDs == rules.map(\.id))
    }

    @Test("removeAll does nothing when none of the rules are present")
    func removeAllDoesNothingWhenNonePresent() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        try await store.removeAll([makeRule()], reason: "clear")

        #expect(service.removedRuleIDs.isEmpty)
    }

    // MARK: updateAll

    @Test("updateAll forwards each matching rule and leaves userRules unchanged")
    func updateAllReplacesAndForwards() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])
        let updated = FAARule(id: rule.id, protectedPathPrefix: "/updated")

        try await store.updateAll([updated], reason: "update")

        #expect(store.userRules == [rule])
        #expect(service.updatedRules == [updated])
    }

    @Test("updateAll does nothing when none of the rules are present")
    func updateAllDoesNothingWhenNonePresent() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        try await store.updateAll([makeRule()], reason: "update")

        #expect(service.updatedRules.isEmpty)
    }

    // MARK: replaceAll

    @Test("replaceAll forwards removes then adds and leaves userRules unchanged")
    func replaceAllSwapsRules() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let old = makeRule(path: "/old")
        store.receivedUserRules([old])
        let new = makeRule(path: "/new")

        try await store.replaceAll([old], with: [new], reason: "replace")

        #expect(store.userRules == [old])
        #expect(service.removedRuleIDs == [old.id])
        #expect(service.addedRules == [new])
    }

    // MARK: allowAncestor

    @Test("allowAncestor forwards the rule with the added ancestor signature and leaves userRules unchanged")
    func allowAncestorForwardsSignature() async throws {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedUserRules([rule])

        try await store.allowAncestor(teamID: "TEAM1", signingID: "com.example.launcher", inRule: rule.id)

        let expectedSig = ProcessSignature(teamID: "TEAM1", signingID: "com.example.launcher")
        #expect(service.updatedRules.map(\.allowedAncestorSignatures) == [[expectedSig]])
        #expect(store.userRules == [rule])
    }

    // MARK: receivedManagedRules / receivedUserRules

    @Test("receivedManagedRules updates managedRules")
    func receivedManagedRulesUpdates() {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rules = [makeRule()]

        store.receivedManagedRules(rules)

        #expect(store.managedRules == rules)
    }

    @Test("receivedUserRules updates userRules")
    func receivedUserRulesUpdates() {
        let service = FakePolicyService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rules = [makeRule()]

        store.receivedUserRules(rules)

        #expect(store.userRules == rules)
    }

    // MARK: doubleStarCompatibilityRuleCount

    @Test("counts user and managed rules in double-star compatibility mode")
    func countsDoubleStarCompatibilityRules() {
        let store = PolicyStore(service: FakePolicyService(), authenticate: approvedAuth)
        store.receivedUserRules([
            FAARule(protectedPathPrefix: "/a/**/secret", doubleStarParentMatching: .stopAtDoubleStar),
            FAARule(protectedPathPrefix: "/b/**/secret"),
        ])
        store.receivedManagedRules([
            FAARule(protectedPathPrefix: "/c/**/secret", source: .mdm, doubleStarParentMatching: .stopAtDoubleStar),
        ])

        #expect(store.doubleStarCompatibilityRuleCount(builtInPresetRules: []) == 2)
    }

    @Test("a plain pattern set to stopAtDoubleStar is not counted")
    func plainPatternIsNotCounted() {
        let store = PolicyStore(service: FakePolicyService(), authenticate: approvedAuth)
        store.receivedUserRules([
            FAARule(protectedPathPrefix: "/a/secret", doubleStarParentMatching: .stopAtDoubleStar),
        ])

        #expect(store.doubleStarCompatibilityRuleCount(builtInPresetRules: []) == 0)
    }

    // MARK: - push state

    @Test("user rules wait for the first push")
    func userRulesAwaitFirstPush() {
        let store = PolicyStore(service: FakePolicyService(), authenticate: approvedAuth)

        #expect(store.userRulesPushState == .awaitingFirstPush)
    }

    @Test("an empty user rules push counts as received")
    func emptyUserRulesPushIsReceived() {
        let store = PolicyStore(service: FakePolicyService(), authenticate: approvedAuth)

        store.receivedUserRules([])

        #expect(store.userRulesPushState == .received)
    }
}
