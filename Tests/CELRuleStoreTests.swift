//
//  CELRuleStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CEL rule store")
@MainActor
struct CELRuleStoreTests {
    private enum Step: Equatable {
        case authenticate(String)
        case add(UUID)
        case update(UUID)
        case remove(UUID)
    }

    @MainActor
    private final class FakeStepLog {
        private(set) var steps: [Step] = []
        func record(_ step: Step) { steps.append(step) }
    }

    @MainActor
    private final class FakeCELRuleService: CELRuleServiceProtocol {
        private let log: FakeStepLog

        init(log: FakeStepLog) {
            self.log = log
        }

        func addCELRule(_ definition: CELRuleDefinition) async throws { log.record(.add(definition.id)) }
        func updateCELRule(_ definition: CELRuleDefinition) async throws { log.record(.update(definition.id)) }
        func removeCELRule(ruleID: UUID) async throws { log.record(.remove(ruleID)) }
    }

    private struct FakeAuthenticationFailure: Error {}

    private static func fakeAuthenticate(recordingInto log: FakeStepLog) -> Authenticate {
        { reason in await log.record(.authenticate(reason)) }
    }

    private static let failingAuthenticate: Authenticate = { _ in throw FakeAuthenticationFailure() }

    private static func definition() -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "Protect PAM configuration",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/etc/pam.d",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    @Test("save authenticates before it sends")
    func saveAuthenticatesBeforeItSends() async throws {
        let log = FakeStepLog()
        let store = CELRuleStore(service: FakeCELRuleService(log: log), authenticate: Self.fakeAuthenticate(recordingInto: log))
        let definition = Self.definition()

        try await store.save(definition, mode: .add)

        #expect(log.steps == [.authenticate("Add a CEL rule"), .add(definition.id)])
    }

    @Test("a failed authentication sends nothing")
    func failedAuthenticationSendsNothing() async {
        let log = FakeStepLog()
        let store = CELRuleStore(service: FakeCELRuleService(log: log), authenticate: Self.failingAuthenticate)

        await #expect(throws: FakeAuthenticationFailure.self) {
            try await store.save(Self.definition(), mode: .add)
        }
        await #expect(throws: FakeAuthenticationFailure.self) {
            try await store.remove(Self.definition())
        }

        #expect(log.steps.isEmpty)
    }

    @Test("update sends updateCELRule")
    func updateSendsUpdateCELRule() async throws {
        let log = FakeStepLog()
        let store = CELRuleStore(service: FakeCELRuleService(log: log), authenticate: Self.fakeAuthenticate(recordingInto: log))
        let definition = Self.definition()

        try await store.save(definition, mode: .update)

        #expect(log.steps == [.authenticate("Update a CEL rule"), .update(definition.id)])
    }

    @Test("remove authenticates before it sends the rule ID")
    func removeAuthenticatesBeforeItSends() async throws {
        let log = FakeStepLog()
        let store = CELRuleStore(service: FakeCELRuleService(log: log), authenticate: Self.fakeAuthenticate(recordingInto: log))
        let definition = Self.definition()

        try await store.remove(definition)

        #expect(log.steps == [.authenticate("Remove a CEL rule"), .remove(definition.id)])
    }
}
