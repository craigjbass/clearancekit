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
    private let client = XPCClient()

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

    @Test("setCELEngineDecides throws serviceBuildNotConfirmed and sends nothing for a different build")
    func setCELEngineDecidesForDifferentBuild() async {
        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        await #expect(throws: PolicyServiceError.serviceBuildNotConfirmed) {
            try await client.setCELEngineDecides(false)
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
        #expect(client.celRuleListAvailability == .awaitingFirstState)
        #expect(client.celEngineDecides)
        #expect(client.celEngineManagement == .userSetting)
    }

    @Test("a different build marks the CEL rule list as not confirmed")
    func differentBuildMarksListNotConfirmed() async {
        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        #expect(client.celRuleListAvailability == .serviceBuildNotConfirmed)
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
