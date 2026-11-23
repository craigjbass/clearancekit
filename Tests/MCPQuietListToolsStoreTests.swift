//
//  MCPQuietListToolsStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

// MARK: - FakeMCPQuietListToolsService

@MainActor
private final class FakeMCPQuietListToolsService: MCPQuietListToolsServiceProtocol {
    private(set) var savedAccess: [MCPQuietListToolsAccess] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies with an outcome that is not `applied`.
    var failure: PolicyServiceError?

    func setMCPQuietListToolsAccess(_ access: MCPQuietListToolsAccess) async throws {
        if let failure { throw failure }
        savedAccess.append(access)
    }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let failingAuth: Authenticate = { _ in throw AuthError() }

private final class AuthenticationRecorder: Sendable {
    private let recordedReasons = OSAllocatedUnfairLock<[String]>(initialState: [])

    var reasons: [String] { recordedReasons.withLock { $0 } }

    var authenticate: Authenticate {
        { reason in self.recordedReasons.withLock { $0.append(reason) } }
    }
}

@Suite("MCPQuietListToolsStore")
@MainActor
struct MCPQuietListToolsStoreTests {

    @Test("the access is unknown until the first push")
    func accessUnknownUntilPush() {
        let store = MCPQuietListToolsStore(service: FakeMCPQuietListToolsService(), authenticate: AuthenticationRecorder().authenticate)

        #expect(store.access == nil)

        store.receivedAccess(.disabled)

        #expect(store.access == .disabled)
    }

    @Test("a change asks for Touch ID, sends the value and leaves the access unchanged until the push")
    func changeSendsValueAndWaitsForPush() async throws {
        let service = FakeMCPQuietListToolsService()
        let recorder = AuthenticationRecorder()
        let store = MCPQuietListToolsStore(service: service, authenticate: recorder.authenticate)
        store.receivedAccess(.disabled)

        try await store.setAccess(.enabled)

        #expect(recorder.reasons == ["Let MCP agents change the quiet list"])
        #expect(service.savedAccess == [.enabled])
        #expect(store.access == .disabled)

        store.receivedAccess(.enabled)

        #expect(store.access == .enabled)
    }

    @Test("turning the tools off asks for Touch ID with its own reason")
    func disableReason() async throws {
        let recorder = AuthenticationRecorder()
        let store = MCPQuietListToolsStore(service: FakeMCPQuietListToolsService(), authenticate: recorder.authenticate)

        try await store.setAccess(.disabled)

        #expect(recorder.reasons == ["Stop MCP agents changing the quiet list"])
    }

    @Test("a failed authentication sends nothing")
    func failedAuthenticationSendsNothing() async {
        let service = FakeMCPQuietListToolsService()
        let store = MCPQuietListToolsStore(service: service, authenticate: failingAuth)
        store.receivedAccess(.disabled)

        await #expect(throws: AuthError.self) {
            try await store.setAccess(.enabled)
        }

        #expect(service.savedAccess == [])
    }

    @Test("a rejected write throws and leaves the access unchanged")
    func rejectedWriteThrows() async {
        let service = FakeMCPQuietListToolsService()
        service.failure = .rejectedByService
        let store = MCPQuietListToolsStore(service: service, authenticate: AuthenticationRecorder().authenticate)
        store.receivedAccess(.disabled)

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.setAccess(.enabled)
        }

        #expect(store.access == .disabled)
    }
}
