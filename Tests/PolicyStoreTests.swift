//
//  PolicyStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakeCELRuleService

@MainActor
private final class FakeCELRuleService: CELRuleServiceProtocol {
    private(set) var addedRules: [CELRuleDefinition] = []
    private(set) var updatedRules: [CELRuleDefinition] = []
    private(set) var removedRuleIDs: [UUID] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it rejects the write.
    var failure: PolicyServiceError?

    private func requireAccepted() throws {
        guard let failure else { return }
        throw failure
    }

    func addCELRule(_ definition: CELRuleDefinition) async throws { try requireAccepted(); addedRules.append(definition) }
    func updateCELRule(_ definition: CELRuleDefinition) async throws { try requireAccepted(); updatedRules.append(definition) }
    func removeCELRule(ruleID: UUID) async throws { try requireAccepted(); removedRuleIDs.append(ruleID) }
    func setCELEngineDecides(_ enabled: Bool) async throws { Issue.record("PolicyStore does not change the CEL engine") }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let approvedAuth: Authenticate = { _ in }
private let failingAuth: Authenticate = { _ in throw AuthError() }

// MARK: - Helpers

private func makeRule(
    path: String = "/protected/path",
    id: UUID = UUID(),
    evaluation: String = "DENY",
    doubleStarParentMatching: DoubleStarParentMatching = .allNestedDirectories
) -> CELRuleDefinition {
    CELRuleDefinition(
        id: id,
        title: path,
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: path,
        appliesCondition: nil,
        evaluation: evaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        doubleStarParentMatching: doubleStarParentMatching,
        tests: []
    )
}

private func pushedList(user: [CELRuleDefinition] = [], managed: [CELRuleDefinition] = []) -> PushedCELRuleList {
    PushedCELRuleList(userRules: user, managedRules: managed, compileFailures: [], usesDeprecatedFAAPolicyKey: false)
}

// MARK: - PolicyStoreTests

@Suite("PolicyStore")
@MainActor
struct PolicyStoreTests {

    // MARK: add

    @Test("add forwards the rule to the service and leaves userRules unchanged until the push")
    func addForwardsRuleAndWaitsForPush() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()

        try await store.add(rule)

        #expect(store.userRules.isEmpty)
        #expect(service.addedRules == [rule])

        store.receivedRuleList(pushedList(user: [rule]))

        #expect(store.userRules == [rule])
    }

    @Test("add throws and leaves userRules unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakeCELRuleService()
        service.failure = .rejectedByService
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let existing = makeRule(path: "/existing")
        store.receivedRuleList(pushedList(user: [existing]))

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(makeRule(path: "/new"))
        }

        #expect(store.userRules == [existing])
        #expect(service.addedRules.isEmpty)
    }

    @Test("add does nothing when authentication fails")
    func addDoesNothingOnAuthFailure() async {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: failingAuth)

        await #expect(throws: AuthError.self) {
            try await store.add(makeRule())
        }

        #expect(service.addedRules.isEmpty)
    }

    // MARK: update

    @Test("update forwards the rule to the service and leaves userRules unchanged until the push")
    func updateForwardsRuleAndWaitsForPush() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))
        let updated = makeRule(path: "/updated/path", id: rule.id)

        let outcome = try await store.update(updated)

        #expect(outcome == .updated)
        #expect(store.userRules == [rule])
        #expect(service.updatedRules == [updated])

        store.receivedRuleList(pushedList(user: [updated]))

        #expect(store.userRules == [updated])
    }

    @Test("update reports a rule that is not in userRules and sends nothing")
    func updateReportsUnknownRule() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        let outcome = try await store.update(makeRule())

        #expect(outcome == .ruleNotFound)
        #expect(service.updatedRules.isEmpty)
    }

    @Test("update of a managed rule sends nothing")
    func updateOfManagedRuleSendsNothing() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let managed = makeRule()
        store.receivedRuleList(pushedList(managed: [managed]))

        let outcome = try await store.update(managed)

        #expect(outcome == .ruleNotFound)
        #expect(service.updatedRules.isEmpty)
    }

    // MARK: remove

    @Test("remove forwards the ID to the service and leaves userRules unchanged until the push")
    func removeForwardsIDAndWaitsForPush() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))

        try await store.remove(rule)

        #expect(store.userRules == [rule])
        #expect(service.removedRuleIDs == [rule.id])

        store.receivedRuleList(pushedList())

        #expect(store.userRules.isEmpty)
    }

    // MARK: allowProcess

    @Test("allow process on a CEL rule saves the wrapped evaluation")
    func allowProcessSavesWrappedEvaluation() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))

        _ = try await store.allowProcess(role: .checkedProcess, teamID: "TEAM1", signingID: "com.example.a", inRule: rule.id)

        let expected = makeRule(id: rule.id, evaluation: #"process.signature in ["TEAM1:com.example.a"] ? ALLOW : (DENY)"#)
        #expect(service.updatedRules == [expected])
        #expect(store.userRules == [rule])

        store.receivedRuleList(pushedList(user: [expected]))

        #expect(store.userRules == [expected])
    }

    @Test("allow process uses the Apple team ID when the team ID is empty")
    func allowProcessUsesAppleTeamIDForEmptyTeamID() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))

        _ = try await store.allowProcess(role: .checkedProcess, teamID: "", signingID: "com.apple.thing", inRule: rule.id)

        #expect(service.updatedRules.map(\.evaluation) == [#"process.signature in ["apple:com.apple.thing"] ? ALLOW : (DENY)"#])
    }

    @Test("allow process keeps the other fields of the rule")
    func allowProcessKeepsOtherFields() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule(path: "/a/**/secret", doubleStarParentMatching: .stopAtDoubleStar)
        store.receivedRuleList(pushedList(user: [rule]))

        _ = try await store.allowProcess(role: .checkedProcess, teamID: "TEAM1", signingID: "com.example.a", inRule: rule.id)

        let updated = try #require(service.updatedRules.first)
        #expect(updated.id == rule.id)
        #expect(updated.title == rule.title)
        #expect(updated.appliesPath == rule.appliesPath)
        #expect(updated.doubleStarParentMatching == .stopAtDoubleStar)
    }

    @Test("allow process on a managed rule sends nothing")
    func allowProcessOnManagedRuleSendsNothing() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let managed = makeRule()
        store.receivedRuleList(pushedList(managed: [managed]))

        _ = try await store.allowProcess(role: .checkedProcess, teamID: "TEAM1", signingID: "com.example.a", inRule: managed.id)

        #expect(service.updatedRules.isEmpty)
    }

    // MARK: allowAncestor

    @Test("allow ancestor on a CEL rule saves the wrapped evaluation")
    func allowAncestorSavesWrappedEvaluation() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))

        _ = try await store.allowAncestor(role: .checkedProcess, teamID: "TEAM1", signingID: "com.example.launcher", inRule: rule.id)

        #expect(service.updatedRules.map(\.evaluation) == [#"process.ancestors.exists(ancestor, ancestor.signature in ["TEAM1:com.example.launcher"]) ? ALLOW : (DENY)"#])
        #expect(store.userRules == [rule])
    }

    // MARK: allow for a responsible process

    @Test("allow process as the responsible process saves the clause in the responsible branch")
    func allowResponsibleProcessSavesClauseInResponsibleBranch() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let translated = FAARuleTranslator.definition(for: FAARule(protectedPathPrefix: "/a"))
        store.receivedRuleList(pushedList(user: [translated]))

        let outcome = try await store.allowProcess(role: .responsibleProcess, teamID: "TEAM1", signingID: "com.example.a", inRule: translated.id)

        let expected = CELAllowClause.allowingResponsibleProcess(signature: ProcessSignature(teamID: "TEAM1", signingID: "com.example.a"), in: translated.evaluation)
        #expect(outcome == .allowed)
        #expect(service.updatedRules.map { CELAllowClauseEdit.edited($0.evaluation) } == [expected])
    }

    @Test("allow ancestor as the responsible process saves the clause in the responsible branch")
    func allowResponsibleAncestorSavesClauseInResponsibleBranch() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let translated = FAARuleTranslator.definition(for: FAARule(protectedPathPrefix: "/a"))
        store.receivedRuleList(pushedList(user: [translated]))

        let outcome = try await store.allowAncestor(role: .responsibleProcess, teamID: "TEAM1", signingID: "com.example.launcher", inRule: translated.id)

        let expected = CELAllowClause.allowingResponsibleAncestor(signature: ProcessSignature(teamID: "TEAM1", signingID: "com.example.launcher"), in: translated.evaluation)
        #expect(outcome == .allowed)
        #expect(service.updatedRules.map { CELAllowClauseEdit.edited($0.evaluation) } == [expected])
    }

    @Test("allow process as the responsible process on a hand-written rule asks for the rule editor before authentication and sends nothing")
    func allowResponsibleProcessOnHandWrittenRuleNeedsRuleEditor() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: failingAuth)
        let rule = makeRule(evaluation: "responsible == null ? DENY : ALLOW")
        store.receivedRuleList(pushedList(user: [rule]))

        let outcome = try await store.allowProcess(role: .responsibleProcess, teamID: "TEAM1", signingID: "com.example.a", inRule: rule.id)

        #expect(outcome == .needsRuleEditor)
        #expect(service.updatedRules.isEmpty)
    }

    @Test("allow process on a rule that is not a user rule reports the rule as not found")
    func allowProcessOnUnknownRuleReportsNotFound() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        let outcome = try await store.allowProcess(role: .checkedProcess, teamID: "TEAM1", signingID: "com.example.a", inRule: UUID())

        #expect(outcome == .ruleNotFound)
        #expect(service.updatedRules.isEmpty)
    }

    // MARK: addAll

    @Test("addAll forwards each new rule in order and leaves userRules unchanged")
    func addAllForwardsNewRules() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rules = [makeRule(path: "/a"), makeRule(path: "/b")]

        try await store.addAll(rules, reason: "import")

        #expect(store.userRules.isEmpty)
        #expect(service.addedRules == rules)
    }

    @Test("addAll throws and sends nothing when the service rejects the write")
    func addAllThrowsWhenServiceRejects() async {
        let service = FakeCELRuleService()
        service.failure = .notConnected
        let store = PolicyStore(service: service, authenticate: approvedAuth)

        await #expect(throws: PolicyServiceError.notConnected) {
            try await store.addAll([makeRule(path: "/a"), makeRule(path: "/b")], reason: "import")
        }

        #expect(service.addedRules.isEmpty)
    }

    @Test("addAll skips rules already in userRules")
    func addAllSkipsDuplicates() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let existing = makeRule(path: "/existing")
        store.receivedRuleList(pushedList(user: [existing]))
        let new = makeRule(path: "/new")

        try await store.addAll([existing, new], reason: "import")

        #expect(service.addedRules == [new])
    }

    @Test("addAll does nothing when all rules are already present")
    func addAllDoesNothingWhenAllPresent() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: failingAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))

        try await store.addAll([rule], reason: "import")

        #expect(service.addedRules.isEmpty)
    }

    // MARK: removeAll

    @Test("removeAll forwards each present ID and leaves userRules unchanged")
    func removeAllForwardsPresentIDs() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rules = [makeRule(path: "/a"), makeRule(path: "/b")]
        store.receivedRuleList(pushedList(user: rules))

        try await store.removeAll(ruleIDs: rules.map(\.id) + [UUID()], reason: "clear")

        #expect(store.userRules == rules)
        #expect(service.removedRuleIDs == rules.map(\.id))
    }

    @Test("removeAll does nothing when none of the rules are present")
    func removeAllDoesNothingWhenNonePresent() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: failingAuth)

        try await store.removeAll(ruleIDs: [UUID()], reason: "clear")

        #expect(service.removedRuleIDs.isEmpty)
    }

    // MARK: updateAll

    @Test("updateAll forwards each matching rule and leaves userRules unchanged")
    func updateAllForwardsMatchingRules() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let rule = makeRule()
        store.receivedRuleList(pushedList(user: [rule]))
        let updated = makeRule(path: "/updated", id: rule.id)

        try await store.updateAll([updated, makeRule(path: "/absent")], reason: "update")

        #expect(store.userRules == [rule])
        #expect(service.updatedRules == [updated])
    }

    @Test("updateAll does nothing when none of the rules are present")
    func updateAllDoesNothingWhenNonePresent() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: failingAuth)

        try await store.updateAll([makeRule()], reason: "update")

        #expect(service.updatedRules.isEmpty)
    }

    // MARK: replaceAll

    @Test("replaceAll removes the present old rules, then adds the new rules")
    func replaceAllSwapsRules() async throws {
        let service = FakeCELRuleService()
        let store = PolicyStore(service: service, authenticate: approvedAuth)
        let old = makeRule(path: "/old")
        store.receivedRuleList(pushedList(user: [old]))
        let new = makeRule(path: "/new")

        try await store.replaceAll(ruleIDs: [old.id, UUID()], with: [new], reason: "replace")

        #expect(store.userRules == [old])
        #expect(service.removedRuleIDs == [old.id])
        #expect(service.addedRules == [new])
    }

    // MARK: receivedRuleList

    @Test("receivedRuleList updates every list")
    func receivedRuleListUpdatesEveryList() {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)
        let user = makeRule(path: "/user")
        let managed = makeRule(path: "/managed")
        let failure = CELRuleCompileFailure(
            ruleID: user.id,
            source: .user,
            title: user.title,
            appliesPath: user.appliesPath,
            errorText: "unknown identifier",
            enforcement: .deniesAllAccess
        )

        store.receivedRuleList(PushedCELRuleList(
            userRules: [user],
            managedRules: [managed],
            compileFailures: [failure],
            usesDeprecatedFAAPolicyKey: true
        ))

        #expect(store.userRules == [user])
        #expect(store.managedRules == [managed])
        #expect(store.compileFailures == [failure])
        #expect(store.usesDeprecatedFAAPolicyKey)
    }

    @Test("the built-in rules are the built-in CEL rules")
    func builtinRulesAreBuiltinCELRules() {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)

        #expect(store.builtinRules == builtinCELRules)
    }

    // MARK: doubleStarCompatibilityRuleCount

    @Test("counts user and managed rules in double-star compatibility mode")
    func countsDoubleStarCompatibilityRules() {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)
        store.receivedRuleList(pushedList(
            user: [
                makeRule(path: "/a/**/secret", doubleStarParentMatching: .stopAtDoubleStar),
                makeRule(path: "/b/**/secret"),
            ],
            managed: [
                makeRule(path: "/c/**/secret", doubleStarParentMatching: .stopAtDoubleStar),
            ]
        ))

        #expect(store.doubleStarCompatibilityRuleCount(builtInPresetRules: []) == 2)
    }

    @Test("a plain pattern set to stopAtDoubleStar is not counted")
    func plainPatternIsNotCounted() {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)
        store.receivedRuleList(pushedList(user: [makeRule(path: "/a/secret", doubleStarParentMatching: .stopAtDoubleStar)]))

        #expect(store.doubleStarCompatibilityRuleCount(builtInPresetRules: []) == 0)
    }
}
