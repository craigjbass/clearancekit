//
//  MCPRuleListAvailabilityTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@MainActor
private final class FakeCELRuleService: CELRuleServiceProtocol {
    func addCELRule(_ definition: CELRuleDefinition) async throws {}
    func updateCELRule(_ definition: CELRuleDefinition) async throws {}
    func removeCELRule(ruleID: UUID) async throws {}
}

private let approvedAuth: Authenticate = { _ in }

private func makeRule() -> CELRuleDefinition {
    CELRuleDefinition(
        id: UUID(),
        title: "Secrets",
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/*/Secrets",
        appliesCondition: nil,
        evaluation: "DENY",
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    )
}

// AR-34, AR-10: the rule tools read the rule lists. A list that has not
// arrived is a declared failure, never "0 user rules".
@Suite("MCP rule list availability")
@MainActor
struct MCPRuleListAvailabilityTests {
    @Test("the rule tools refuse to read the lists before the first state arrives")
    func listsBeforeFirstStateAreADeclaredFailure() {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)

        #expect(throws: MCPToolFailure.ruleListUnavailable(.awaitingFirstState)) {
            try mcpReceivedRuleLists(store.readRuleLists())
        }
    }

    @Test("the rule tools refuse to read the lists when opfilter is a different build")
    func listsFromDifferentBuildAreADeclaredFailure() {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)
        store.receivedRuleList(PushedCELRuleList(userRules: [makeRule()], managedRules: [], compileFailures: [], usesDeprecatedFAAPolicyKey: false, readiness: .configured))
        store.ruleListNotReceived(.serviceBuildNotConfirmed)

        #expect(throws: MCPToolFailure.ruleListUnavailable(.serviceBuildNotConfirmed)) {
            try mcpReceivedRuleLists(store.readRuleLists())
        }
    }

    @Test("the rule tools read the received lists")
    func receivedListsAreRead() throws {
        let store = PolicyStore(service: FakeCELRuleService(), authenticate: approvedAuth)
        let user = makeRule()
        store.receivedRuleList(PushedCELRuleList(userRules: [user], managedRules: [], compileFailures: [], usesDeprecatedFAAPolicyKey: false, readiness: .configured))

        let lists = try mcpReceivedRuleLists(store.readRuleLists())

        #expect(lists == ReceivedCELRuleLists(userRules: [user], managedRules: []))
    }

    @Test("the failure text tells the agent that the rules are not known")
    func failureText() {
        #expect(MCPToolFailure.ruleListUnavailable(.awaitingFirstState).message
            == "The rules are not known yet. ClearanceKit has not received the rule list from its system extension. Try again in a moment.")
        #expect(MCPToolFailure.ruleListUnavailable(.serviceBuildNotConfirmed).message
            == "The rules are not known. The system extension is not confirmed as the same version as ClearanceKit. Update or reactivate the system extension.")
    }
}
