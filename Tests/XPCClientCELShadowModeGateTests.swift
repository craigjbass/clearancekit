//
//  XPCClientCELShadowModeGateTests.swift
//  clearancekitTests
//

import Testing

// The client in these tests has no connection. A request that passes the
// same-build gate fails with notConnected, so serviceBuildNotConfirmed shows
// that the gate stopped the request before the client tried to send it.
@Suite("XPCClient CEL shadow mode gate")
@MainActor
struct XPCClientCELShadowModeGateTests {
    private let client = XPCClient()

    @Test("before the service build is reported, the client sends nothing")
    func unknownBuildSendsNothing() async {
        await #expect(throws: PolicyServiceError.serviceBuildNotConfirmed) {
            try await client.setCELShadowModeEnabled(true)
        }
    }

    @Test("with a different service build, the client sends nothing")
    func differentBuildSendsNothing() async {
        await client.serviceBuildReported(serviceBuild: "def456", appBuild: "abc123")

        await #expect(throws: PolicyServiceError.serviceBuildNotConfirmed) {
            try await client.setCELShadowModeEnabled(true)
        }
    }

    @Test("with the same service build, the client sends the request")
    func sameBuildSendsRequest() async {
        await client.serviceBuildReported(serviceBuild: "abc123", appBuild: "abc123")

        await #expect(throws: PolicyServiceError.notConnected) {
            try await client.setCELShadowModeEnabled(true)
        }
    }
}
