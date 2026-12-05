//
//  AuditLogAllowDecisionsStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakeAuditLogAllowDecisionsService

@MainActor
private final class FakeAuditLogAllowDecisionsService: AuditLogAllowDecisionsServiceProtocol {
    private(set) var savedAllowDecisions: [AuditLogAllowDecisions] = []

    /// When set, every write throws this error and records nothing, as opfilter
    /// does when it replies with an outcome that is not `applied`.
    var failure: PolicyServiceError?

    func setAuditLogAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) async throws {
        if let failure { throw failure }
        savedAllowDecisions.append(allowDecisions)
    }
}

// MARK: - Auth helpers

private struct AuthError: Error {}

private let approvedAuth: Authenticate = { _ in }
private let failingAuth: Authenticate = { _ in throw AuthError() }

@Suite("AuditLogAllowDecisionsStore")
@MainActor
struct AuditLogAllowDecisionsStoreTests {
    private let omitted = AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .omitted)
    private let logged = AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .logged)

    @Test("the setting is unknown until the first push")
    func settingUnknownUntilPush() {
        let store = AuditLogAllowDecisionsStore(service: FakeAuditLogAllowDecisionsService(), authenticate: approvedAuth)

        #expect(store.setting == nil)

        store.receivedSetting(omitted)

        #expect(store.setting == omitted)
    }

    @Test("a change sends the value and leaves the setting unchanged until the push")
    func changeSendsValueAndWaitsForPush() async throws {
        let service = FakeAuditLogAllowDecisionsService()
        let store = AuditLogAllowDecisionsStore(service: service, authenticate: approvedAuth)
        store.receivedSetting(omitted)

        try await store.setUserAllowDecisions(.logged)

        #expect(service.savedAllowDecisions == [.logged])
        #expect(store.setting == omitted)

        store.receivedSetting(logged)

        #expect(store.setting == logged)
    }

    @Test("a failed authentication sends nothing")
    func failedAuthenticationSendsNothing() async {
        let service = FakeAuditLogAllowDecisionsService()
        let store = AuditLogAllowDecisionsStore(service: service, authenticate: failingAuth)
        store.receivedSetting(omitted)

        await #expect(throws: AuthError.self) {
            try await store.setUserAllowDecisions(.logged)
        }

        #expect(service.savedAllowDecisions.isEmpty)
    }

    @Test("a rejected write throws and leaves the setting unchanged")
    func rejectedWriteThrows() async {
        let service = FakeAuditLogAllowDecisionsService()
        service.failure = .rejectedByService
        let store = AuditLogAllowDecisionsStore(service: service, authenticate: approvedAuth)
        store.receivedSetting(omitted)

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.setUserAllowDecisions(.logged)
        }

        #expect(store.setting == omitted)
    }
}
