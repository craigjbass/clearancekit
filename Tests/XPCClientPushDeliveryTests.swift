//
//  XPCClientPushDeliveryTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Combine

@Suite("XPCClient push delivery")
@MainActor
struct XPCClientPushDeliveryTests {
    private static let maximumYields = 100

    private let client: XPCClient
    private let receivers: XPCPushReceivers

    init() {
        let client = XPCClient()
        let approvedAuth: Authenticate = { _ in }
        receivers = XPCPushReceivers(
            policyStore: PolicyStore(service: client, authenticate: approvedAuth),
            allowlistStore: AllowlistStore(service: client, authenticate: approvedAuth),
            quietListStore: QuietListStore(service: client, authenticate: approvedAuth),
            jailStore: JailStore(service: client, authenticate: approvedAuth),
            bundleUpdaterStore: BundleUpdaterStore(service: client, authenticate: approvedAuth),
            auditLogPrivacyStore: AuditLogPrivacyStore(service: client, authenticate: approvedAuth),
            auditLogAllowDecisionsStore: AuditLogAllowDecisionsStore(service: client, authenticate: approvedAuth),
            mcpQuietListToolsStore: MCPQuietListToolsStore(service: client, authenticate: approvedAuth),
            authorizationRequestWindow: AuthorizationRequestWindow()
        )
        client.attachPushReceivers(receivers)
        self.client = client
    }

    private func yieldUntil(_ condition: () -> Bool) async {
        for _ in 0..<Self.maximumYields where !condition() {
            await Task.yield()
        }
    }

    // AR-16: an older opfilter still pushes FAA rule lists. The app reads rules
    // only from the CEL rule stream, so these pushes change nothing.
    @Test("an FAA user rules push and an FAA managed rules push leave the policy store unchanged")
    func faaRulePushesLeavePolicyStoreUnchanged() async throws {
        let rule = FAARule(protectedPathPrefix: "/protected/path")
        let pushedRules = try JSONEncoder().encode([rule]) as NSData

        client.userRulesUpdated(pushedRules)
        client.managedRulesUpdated(pushedRules)
        await yieldUntil { !receivers.policyStore.userRules.isEmpty || !receivers.policyStore.managedRules.isEmpty }

        #expect(receivers.policyStore.userRules.isEmpty)
        #expect(receivers.policyStore.managedRules.isEmpty)
    }

    @Test("an MCP quiet list tools push reaches the attached store")
    func mcpQuietListToolsPushReachesStore() async throws {
        let pushedAccess = try JSONEncoder().encode(MCPQuietListToolsAccess.enabled) as NSData

        client.mcpQuietListToolsAccessUpdated(pushedAccess)
        await yieldUntil { receivers.mcpQuietListToolsStore.access != nil }

        #expect(receivers.mcpQuietListToolsStore.access == .enabled)
    }

    @Test("a disconnect clears the CEL rule lists and waits for the first state again")
    func disconnectClearsCELRuleLists() {
        let rule = CELRuleDefinition(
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
        receivers.policyStore.receivedRuleList(PushedCELRuleList(userRules: [rule], managedRules: [rule], compileFailures: [], usesDeprecatedFAAPolicyKey: false, readiness: .configured))

        client.disconnect()

        #expect(receivers.policyStore.ruleListAvailability == .unavailable(.awaitingFirstState))
        #expect(receivers.policyStore.userRules.isEmpty)
        #expect(receivers.policyStore.managedRules.isEmpty)
    }

    @Test("a different service build clears the CEL rule lists")
    func differentBuildClearsCELRuleLists() async {
        receivers.policyStore.receivedRuleList(PushedCELRuleList(userRules: [], managedRules: [], compileFailures: [], usesDeprecatedFAAPolicyKey: false, readiness: .configured))

        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        #expect(receivers.policyStore.ruleListAvailability == .unavailable(.serviceBuildNotConfirmed))
    }

    @Test("a disconnect resets the service build compatibility until the new build is reported")
    func disconnectResetsServiceBuildCompatibility() async {
        await client.serviceBuildReported(serviceBuild: "abc123", appBuild: "abc123")
        #expect(client.serviceBuildCompatibility == .sameBuild)

        client.disconnect()

        #expect(client.serviceBuildCompatibility == .unknown)
    }
}
