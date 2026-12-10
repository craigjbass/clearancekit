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

    @Test("a burst of mismatch pushes publishes once per flush")
    func burstOfMismatchPushesPublishesOnce() async {
        var publishCount = 0
        let subscription = client.$celShadowMismatches.dropFirst().sink { _ in publishCount += 1 }
        defer { subscription.cancel() }
        let burstSize = 20
        for index in 0..<burstSize {
            client.celShadowMismatchRecorded(Self.makeMismatch(path: "/\(index)"))
        }
        await yieldUntil { client.pendingCELShadowMismatchCount == burstSize }
        #expect(publishCount == 0)

        client.flushPendingCELShadowMismatches()

        #expect(publishCount == 1)
        #expect(client.celShadowMismatches.count == burstSize)
    }

    @Test("a compile failures push replaces the list")
    func compileFailuresPushReplacesList() async {
        let first = CELShadowCompileFailure(ruleID: UUID(), rulePath: "/a", stage: .typeCheck, errorText: "bad")
        let second = CELShadowCompileFailure(ruleID: UUID(), rulePath: "/b", stage: .typeCheck, errorText: "bad")

        client.celShadowCompileFailuresUpdated([first])
        client.celShadowCompileFailuresUpdated([second])
        await yieldUntil { client.celShadowCompileFailures.map(\.rulePath) == ["/b"] }

        #expect(client.celShadowCompileFailures.map(\.rulePath) == ["/b"])
    }

    private static func makeMismatch(path: String) -> CELShadowMismatch {
        CELShadowMismatch(
            timestamp: Date(timeIntervalSince1970: 0),
            correlationID: UUID(),
            ruleID: UUID(),
            rulePathPattern: "/**",
            ruleSource: "user",
            currentDecisionKind: .allowed,
            celDecisionKind: .denied,
            celError: nil,
            operation: "open",
            accessKind: "read",
            path: path,
            secondaryPath: nil,
            processPath: "/bin/cat",
            processSignature: "",
            responsibleProcessPath: "unknown",
            responsibleProcessSignature: "unknown",
            celAppliesSource: nil,
            celEvaluationSource: "DENY"
        )
    }

    @Test("a disconnect resets the CEL shadow stream gate until the new build is reported")
    func disconnectResetsShadowStreamGate() async {
        await client.serviceBuildReported(serviceBuild: "abc123", appBuild: "abc123")
        #expect(client.serviceBuildCompatibility == .sameBuild)
        #expect(client.celShadowStreamSession.serviceBuildCompatibility == .sameBuild)

        client.disconnect()

        #expect(client.serviceBuildCompatibility == .unknown)
        #expect(client.celShadowStreamSession.serviceBuildCompatibility == .unknown)
    }
}
