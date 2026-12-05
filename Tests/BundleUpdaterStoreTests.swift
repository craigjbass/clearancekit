//
//  BundleUpdaterStoreTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("BundleUpdaterStore")
@MainActor
struct BundleUpdaterStoreTests {
    private let existing = BundleUpdaterSignature(teamID: "TEAM1", signingID: "com.example.updater")
    private let new = BundleUpdaterSignature(teamID: "TEAM2", signingID: "com.example.other")

    @Test("add sends the full list with the new signature and leaves signatures unchanged until the push")
    func addSendsListAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = BundleUpdaterStore(service: service, authenticate: approvedAuth)
        store.receivedSignatures([existing])

        try await store.add(new)

        #expect(service.savedBundleUpdaterSignatures == [[existing, new]])
        #expect(store.signatures == [existing])

        store.receivedSignatures([existing, new])

        #expect(store.signatures == [existing, new])
    }

    @Test("remove sends the list without the signature and leaves signatures unchanged until the push")
    func removeSendsListAndWaitsForPush() async throws {
        let service = FakePolicyService()
        let store = BundleUpdaterStore(service: service, authenticate: approvedAuth)
        store.receivedSignatures([existing, new])

        try await store.remove(existing)

        #expect(service.savedBundleUpdaterSignatures == [[new]])
        #expect(store.signatures == [existing, new])
    }

    @Test("add throws and leaves signatures unchanged when the service rejects the write")
    func addThrowsWhenServiceRejects() async {
        let service = FakePolicyService()
        service.failure = .rejectedByService
        let store = BundleUpdaterStore(service: service, authenticate: approvedAuth)
        store.receivedSignatures([existing])

        await #expect(throws: PolicyServiceError.rejectedByService) {
            try await store.add(new)
        }

        #expect(store.signatures == [existing])
        #expect(service.savedBundleUpdaterSignatures.isEmpty)
    }
}
