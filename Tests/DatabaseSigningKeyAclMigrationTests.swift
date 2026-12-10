//
//  DatabaseSigningKeyAclMigrationTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security
import SQLite3

// MARK: - Fakes

private struct FakeSigningKey: PolicySigningKey {
    func sign(_ payload: Data) throws -> Data {
        Data(payload.reversed())
    }

    func validity(of signature: Data, for payload: Data) -> SignatureValidity {
        signature == Data(payload.reversed()) ? .valid : .invalid
    }
}

private final class FakeEpochRatchetStore: EpochRatchetStore, @unchecked Sendable {
    private let lock = NSLock()
    private var epochs: [String: StoredEpoch] = [:]
    private var removalFailure: KeychainItemRemovalFailure?

    func epoch(forTable table: String) -> StoredEpoch {
        lock.withLock { epochs[table] ?? .notFound }
    }

    func setEpoch(_ epoch: UInt64, forTable table: String) {
        lock.withLock { epochs[table] = .found(epoch) }
    }

    func replaceStoredEpoch(_ storedEpoch: StoredEpoch, forTable table: String) {
        lock.withLock { epochs[table] = storedEpoch }
    }

    func failRemoval(with failure: KeychainItemRemovalFailure) {
        lock.withLock { removalFailure = failure }
    }

    func allowRemoval() {
        lock.withLock { removalFailure = nil }
    }

    func removeAllEpochs() throws(KeychainItemRemovalFailure) {
        lock.lock()
        defer { lock.unlock() }
        if let removalFailure { throw removalFailure }
        epochs.removeAll()
    }
}

/// Models the signing key and the ACL version item in the System Keychain.
/// Removing the version item makes the version read as 0, like a missing
/// item.
private final class FakeSigningKeyMigration: SigningKeyMigration, @unchecked Sendable {
    enum SigningKeyOwner: Equatable {
        case thisBuild(generation: Int)
        case anotherBuild
        case none
    }

    enum FakeKeyCreationFailure: Error {
        case refused
    }

    let currentAclVersion = 4
    private(set) var recordedVersion: Result<Int, AclVersionReadFailure> = .success(4)
    private(set) var signingKey = SigningKeyOwner.thisBuild(generation: 1)
    private var signingKeyRemovalFailure: KeychainItemRemovalFailure?
    private var versionRemovalFailure: KeychainItemRemovalFailure?
    private var keyCreationFails = false

    func simulateItemsOfAnotherBuild(status: OSStatus) {
        recordedVersion = .failure(.ownedByAnotherBuild(status))
        signingKey = .anotherBuild
    }

    func simulateRecordedVersion(_ version: Int) {
        recordedVersion = .success(version)
    }

    func simulateUnreadableVersion(status: OSStatus) {
        recordedVersion = .failure(.unreadable(status))
    }

    func failSigningKeyRemoval(with failure: KeychainItemRemovalFailure) {
        signingKeyRemovalFailure = failure
    }

    func failVersionRemoval(with failure: KeychainItemRemovalFailure) {
        versionRemovalFailure = failure
    }

    func failKeyCreation() {
        keyCreationFails = true
    }

    func recordedAclVersion() throws(AclVersionReadFailure) -> Int {
        try recordedVersion.get()
    }

    func rotateKey() {
        signingKey = .none
    }

    func createKeyIfMissing() throws {
        if keyCreationFails { throw FakeKeyCreationFailure.refused }
        guard signingKey == .none else { return }
        signingKey = .thisBuild(generation: 2)
    }

    func recordCurrentAclVersion() {
        recordedVersion = .success(currentAclVersion)
    }

    func removeSigningKey() throws(KeychainItemRemovalFailure) {
        if let signingKeyRemovalFailure { throw signingKeyRemovalFailure }
        signingKey = .none
    }

    func removeAclVersion() throws(KeychainItemRemovalFailure) {
        if let versionRemovalFailure { throw versionRemovalFailure }
        recordedVersion = .success(0)
    }
}

private struct DatabaseFixture {
    let directory: URL
    let signingKey = FakeSigningKey()
    let ratchetStore = FakeEpochRatchetStore()
    let keyMigration = FakeSigningKeyMigration()

    init() {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("DatabaseTests-\(UUID().uuidString)", isDirectory: true)
    }

    func openDatabase() -> Database {
        Database(
            directory: directory,
            signatureService: TableSignatureService(signingKey: signingKey, ratchetStore: ratchetStore),
            keyMigration: keyMigration
        )
    }

    func removeDirectory() {
        try? FileManager.default.removeItem(at: directory)
    }
}

private func makeRule(prefix: String = "/Users/test/protected") -> FAARule {
    FAARule(
        id: UUID(),
        protectedPathPrefix: prefix,
        allowedSignatures: [ProcessSignature(teamID: "TEAM123456", signingID: "com.example.app")]
    )
}

private struct StoredSignatureRow: Equatable {
    let table: String
    let signature: Data
    let epoch: Int
}

private func storedSignatureRows(_ database: Database) -> [StoredSignatureRow] {
    var rows: [StoredSignatureRow] = []
    database.query("SELECT table_name, signature, epoch FROM data_signatures ORDER BY table_name") { stmt in
        let table = String(cString: sqlite3_column_text(stmt, 0))
        let signature = Data(bytes: sqlite3_column_blob(stmt, 1), count: Int(sqlite3_column_bytes(stmt, 1)))
        rows.append(StoredSignatureRow(table: table, signature: signature, epoch: Int(sqlite3_column_int64(stmt, 2))))
    }
    return rows
}

// MARK: - Tests

@Suite("Database signing-key ACL migration", .serialized)
struct DatabaseSigningKeyAclMigrationTests {

    @Test("keychain items of another build are replaced with a key and a version of this build")
    func keychainItemsOfAnotherBuildAreReplaced() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().seedUserRules([makeRule()])
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .thisBuild(generation: 2))
        #expect(fixture.keyMigration.recordedVersion == .success(4))
    }

    @Test("keychain items of another build have their epochs removed")
    func keychainItemsOfAnotherBuildHaveTheirEpochsRemoved() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().seedUserRules([makeRule()])
        fixture.ratchetStore.replaceStoredEpoch(.unreadable(errSecInteractionNotAllowed), forTable: "user_rules")
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)

        _ = fixture.openDatabase()

        #expect(fixture.ratchetStore.epoch(forTable: "user_rules") == .notFound)
    }

    @Test("a takeover from another build does not re-sign the signed tables")
    func takeoverDoesNotResignTables() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.seedUserRules([makeRule()])
        database.saveUserAllowlist([])
        let rowsBefore = storedSignatureRows(database)
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecAuthFailed)

        let reopened = fixture.openDatabase()

        #expect(storedSignatureRows(reopened) == rowsBefore)
    }

    @Test("a signing key removal failure leaves the epochs and the version of the other build")
    func signingKeyRemovalFailureLeavesEpochsAndVersion() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().seedUserRules([makeRule()])
        let epochBefore = fixture.ratchetStore.epoch(forTable: "user_rules")
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)
        fixture.keyMigration.failSigningKeyRemoval(with: .deleteFailed(errSecAuthFailed))

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .anotherBuild)
        #expect(fixture.ratchetStore.epoch(forTable: "user_rules") == epochBefore)
        #expect(fixture.keyMigration.recordedVersion == .failure(.ownedByAnotherBuild(errSecInteractionNotAllowed)))
    }

    @Test("an epoch removal failure leaves the version of the other build")
    func epochRemovalFailureLeavesVersionOfOtherBuild() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().seedUserRules([makeRule()])
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)
        fixture.ratchetStore.failRemoval(with: .deleteFailed(errSecAuthFailed))

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .none)
        #expect(fixture.keyMigration.recordedVersion == .failure(.ownedByAnotherBuild(errSecInteractionNotAllowed)))
    }

    @Test("a version removal failure leaves the version of the other build and creates no key")
    func versionRemovalFailureLeavesVersionOfOtherBuild() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)
        fixture.keyMigration.failVersionRemoval(with: .deleteFailed(errSecAuthFailed))

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .none)
        #expect(fixture.keyMigration.recordedVersion == .failure(.ownedByAnotherBuild(errSecInteractionNotAllowed)))
    }

    @Test("a takeover that failed part of the way runs again at the next start")
    func partialTakeoverRunsAgain() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)
        fixture.ratchetStore.failRemoval(with: .deleteFailed(errSecAuthFailed))
        _ = fixture.openDatabase()

        fixture.ratchetStore.allowRemoval()
        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .thisBuild(generation: 2))
        #expect(fixture.keyMigration.recordedVersion == .success(4))
    }

    @Test("a key creation failure after a takeover leaves the version unrecorded")
    func keyCreationFailureAfterTakeoverLeavesVersionUnrecorded() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)
        fixture.keyMigration.failKeyCreation()

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .none)
        #expect(fixture.keyMigration.recordedVersion == .success(0))
    }

    @Test("an unreadable ACL version leaves the signing key, the epochs and the version unchanged")
    func unreadableVersionChangesNothing() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().seedUserRules([makeRule()])
        let epochBefore = fixture.ratchetStore.epoch(forTable: "user_rules")
        fixture.keyMigration.simulateUnreadableVersion(status: errSecNotAvailable)

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .thisBuild(generation: 1))
        #expect(fixture.ratchetStore.epoch(forTable: "user_rules") == epochBefore)
        #expect(fixture.keyMigration.recordedVersion == .failure(.unreadable(errSecNotAvailable)))
    }

    @Test("an older recorded ACL version rotates the key and re-signs the verifiable tables")
    func olderVersionRotatesKey() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.keyMigration.simulateRecordedVersion(3)

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .thisBuild(generation: 2))
        #expect(fixture.keyMigration.recordedVersion == .success(4))
    }
}
