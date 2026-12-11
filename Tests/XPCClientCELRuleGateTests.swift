//
//  XPCClientCELRuleGateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// The client in these tests has no connection. A request that passes the
// same-build gate fails with notConnected, so serviceBuildNotConfirmed shows
// that the gate stopped the request before the client tried to send it.
@Suite("XPCClient CEL rule gate")
@MainActor
struct XPCClientCELRuleGateTests {
    private let client: XPCClient
    private let policyStore: PolicyStore

    init() {
        let client = XPCClient()
        let approvedAuth: Authenticate = { _ in }
        let policyStore = PolicyStore(service: client, authenticate: approvedAuth)
        client.attachPushReceivers(XPCPushReceivers(
            policyStore: policyStore,
            allowlistStore: AllowlistStore(service: client, authenticate: approvedAuth),
            quietListStore: QuietListStore(service: client, authenticate: approvedAuth),
            jailStore: JailStore(service: client, authenticate: approvedAuth),
            bundleUpdaterStore: BundleUpdaterStore(service: client, authenticate: approvedAuth),
            auditLogPrivacyStore: AuditLogPrivacyStore(service: client, authenticate: approvedAuth),
            auditLogAllowDecisionsStore: AuditLogAllowDecisionsStore(service: client, authenticate: approvedAuth),
            mcpQuietListToolsStore: MCPQuietListToolsStore(service: client, authenticate: approvedAuth),
            authorizationRequestWindow: AuthorizationRequestWindow()
        ))
        self.client = client
        self.policyStore = policyStore
    }

    @Test("addCELRule throws serviceBuildNotConfirmed and sends nothing before the build is confirmed")
    func addCELRuleBeforeBuildIsConfirmed() async {
        await #expect(throws: PolicyServiceError.serviceBuildNotConfirmed) {
            try await client.addCELRule(makeDefinition())
        }
    }

    @Test("updateCELRule throws serviceBuildNotConfirmed and sends nothing for a different build")
    func updateCELRuleForDifferentBuild() async {
        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        await #expect(throws: PolicyServiceError.serviceBuildNotConfirmed) {
            try await client.updateCELRule(makeDefinition())
        }
    }

    @Test("removeCELRule throws serviceBuildNotConfirmed and sends nothing for a different build")
    func removeCELRuleForDifferentBuild() async {
        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        await #expect(throws: PolicyServiceError.serviceBuildNotConfirmed) {
            try await client.removeCELRule(ruleID: UUID())
        }
    }

    @Test("with the same service build, the client sends the request")
    func sameBuildSendsRequest() async {
        await client.serviceBuildReported(serviceBuild: "abc123", appBuild: "abc123")

        await #expect(throws: PolicyServiceError.notConnected) {
            try await client.addCELRule(makeDefinition())
        }
    }

    @Test("the CEL rule list waits for the first state before the build is reported")
    func listAwaitsFirstState() {
        #expect(policyStore.ruleListAvailability == .unavailable(.awaitingFirstState))
    }

    @Test("a different build marks the CEL rule list as not confirmed")
    func differentBuildMarksListNotConfirmed() async {
        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        #expect(policyStore.ruleListAvailability == .unavailable(.serviceBuildNotConfirmed))
    }

    private func makeDefinition() -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "Rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/tmp/**",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }
}
