//
//  XPCClientPushDeliveryTests.swift
//  clearancekitTests
//

import Testing
import Foundation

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

    @Test("a user rules push reaches the attached policy store")
    func userRulesPushReachesPolicyStore() async throws {
        let rule = FAARule(protectedPathPrefix: "/protected/path")
        let pushedRules = try JSONEncoder().encode([rule]) as NSData

        client.userRulesUpdated(pushedRules)
        await yieldUntil { !receivers.policyStore.userRules.isEmpty }

        #expect(receivers.policyStore.userRules == [rule])
    }

    @Test("an MCP quiet list tools push reaches the attached store")
    func mcpQuietListToolsPushReachesStore() async throws {
        let pushedAccess = try JSONEncoder().encode(MCPQuietListToolsAccess.enabled) as NSData

        client.mcpQuietListToolsAccessUpdated(pushedAccess)
        await yieldUntil { receivers.mcpQuietListToolsStore.access != nil }

        #expect(receivers.mcpQuietListToolsStore.access == .enabled)
    }

    @Test("a jail enabled push reaches the attached jail store")
    func jailEnabledPushReachesJailStore() async {
        client.jailEnabledUpdated(true)
        await yieldUntil { receivers.jailStore.isEnabled }

        #expect(receivers.jailStore.isEnabled)
    }
}
