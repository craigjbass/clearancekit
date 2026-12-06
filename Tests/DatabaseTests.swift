//
//  DatabaseTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security
import SQLite3

// MARK: - Fakes

private final class FakeSigningKey: PolicySigningKey, @unchecked Sendable {
    private let lock = NSLock()
    private var successfulSignaturesLeft = Int.max
    private var recordedPayloads: [Data] = []

    var signedPayloads: [Data] {
        lock.withLock { recordedPayloads }
    }

    func failSigning() {
        failSigning(afterSuccessfulSignatures: 0)
    }

    func failSigning(afterSuccessfulSignatures count: Int) {
        lock.withLock { successfulSignaturesLeft = count }
    }

    func sign(_ payload: Data) throws -> Data {
        try lock.withLock {
            guard successfulSignaturesLeft > 0 else { throw FakeSigningFailure.refused }
            successfulSignaturesLeft -= 1
            recordedPayloads.append(payload)
            return Data(payload.reversed())
        }
    }

    func validity(of signature: Data, for payload: Data) -> SignatureValidity {
        signature == Data(payload.reversed()) ? .valid : .invalid
    }

    enum FakeSigningFailure: Error {
        case refused
    }
}

private final class FakeEpochRatchetStore: EpochRatchetStore, @unchecked Sendable {
    private let lock = NSLock()
    private var epochs: [String: StoredEpoch] = [:]

    func epoch(forTable table: String) -> StoredEpoch {
        lock.withLock { epochs[table] ?? .notFound }
    }

    func setEpoch(_ epoch: UInt64, forTable table: String) {
        lock.withLock { epochs[table] = .found(epoch) }
    }

    func replaceStoredEpoch(_ storedEpoch: StoredEpoch, forTable table: String) {
        lock.withLock { epochs[table] = storedEpoch }
    }

    private var removalFailure: KeychainItemRemovalFailure?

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

private func storedEpoch(_ database: Database, table: String) -> Int? {
    var epoch: Int?
    database.query("SELECT epoch FROM data_signatures WHERE table_name = ?", bindings: [.text(table)]) { stmt in
        epoch = Int(sqlite3_column_int64(stmt, 0))
    }
    return epoch
}

private func isOK<T>(_ result: DatabaseLoadResult<T>) -> Bool {
    if case .ok = result { return true }
    return false
}

private func isSuspect<T>(_ result: DatabaseLoadResult<T>) -> Bool {
    if case .suspect = result { return true }
    return false
}

private func loadedRows<T>(_ result: DatabaseLoadResult<T>) -> [T] {
    switch result {
    case .ok(let rows), .suspect(let rows): rows
    }
}

// MARK: - Tests

@Suite("Database", .serialized)
struct DatabaseTests {

    @Test("a new database applies every migration")
    func newDatabaseAppliesEveryMigration() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        var versions: [Int] = []
        database.query("SELECT version FROM schema_migrations ORDER BY version") { stmt in
            versions.append(Int(sqlite3_column_int64(stmt, 0)))
        }

        #expect(versions == allMigrations.map(\.version))
    }

    @Test("saved user rules load back as verified")
    func savedUserRulesLoadBackAsVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rules = [makeRule(prefix: "/a"), makeRule(prefix: "/b")]

        database.saveUserRules(rules)
        let reopened = fixture.openDatabase()

        let result = reopened.loadUserRulesResult()
        #expect(isOK(result))
        #expect(loadedRows(result) == rules)
    }

    @Test("a row changed outside opfilter loads as suspect")
    func rowChangedOutsideOpfilterLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserRules([makeRule(prefix: "/a")])

        database.execute("UPDATE user_rules SET allowed_process_paths = '[\"/tmp/evil\"]'")

        #expect(isSuspect(database.loadUserRulesResult()))
    }

    @Test("a keychain epoch above the disk epoch loads as suspect")
    func keychainEpochAboveDiskEpochLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserRules([makeRule()])

        fixture.ratchetStore.replaceStoredEpoch(.found(99), forTable: "user_rules")

        #expect(isSuspect(database.loadUserRulesResult()))
    }

    @Test("an unreadable keychain epoch loads as suspect")
    func unreadableKeychainEpochLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserRules([makeRule()])

        fixture.ratchetStore.replaceStoredEpoch(.unreadable(errSecInteractionNotAllowed), forTable: "user_rules")

        #expect(isSuspect(database.loadUserRulesResult()))
    }

    @Test("a committed save writes its epoch to the disk and to the keychain")
    func committedSaveWritesEpochToDiskAndKeychain() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        database.saveUserRules([makeRule()])

        let diskEpoch = storedEpoch(database, table: "user_rules")
        #expect(diskEpoch != nil)
        #expect(fixture.ratchetStore.epoch(forTable: "user_rules") == .found(UInt64(diskEpoch ?? 0)))
    }

    @Test("a signing failure rolls back the rows and leaves the keychain epoch unchanged")
    func signingFailureRollsBack() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let original = [makeRule(prefix: "/original")]
        database.saveUserRules(original)
        let epochBefore = fixture.ratchetStore.epoch(forTable: "user_rules")

        fixture.signingKey.failSigning()
        database.saveUserRules([makeRule(prefix: "/replacement")])

        #expect(loadedRows(database.loadUserRulesResult()) == original)
        #expect(fixture.ratchetStore.epoch(forTable: "user_rules") == epochBefore)
    }

    @Test("each stored table round-trips through save and load")
    func eachStoredTableRoundTrips() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let allowlist = [AllowlistEntry(id: UUID(), signingID: "com.example.a", processPath: "", platformBinary: false, teamID: "TEAM123456")]
        let ancestors = [AncestorAllowlistEntry(id: UUID(), signingID: "com.example.b", processPath: "", platformBinary: true, teamID: "")]
        let quietList = [QuietListEntry(id: UUID(), signingID: "com.example.c", processPath: "", platformBinary: false, teamID: "TEAM123456")]
        let jailRules = [JailRule(id: UUID(), name: "Jail", source: .user, jailedSignature: ProcessSignature(teamID: "TEAM123456", signingID: "com.example.d"), allowedPathPrefixes: ["/tmp"])]
        let flags = [FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true)]
        let updaters = [BundleUpdaterSignature(id: UUID(), teamID: "TEAM123456", signingID: "com.example.updater")]
        let disabledBaseline = ["com.apple.b", "com.apple.a"]

        database.saveUserAllowlist(allowlist)
        database.saveUserAncestorAllowlist(ancestors)
        database.saveUserQuietList(quietList)
        database.saveUserJailRules(jailRules)
        database.saveFeatureFlags(flags)
        database.saveBundleUpdaterSignatures(updaters)
        database.saveUserDisabledBaselineSigningIDs(disabledBaseline)
        let reopened = fixture.openDatabase()

        #expect(loadedRows(reopened.loadUserAllowlistResult()).map(\.id) == allowlist.map(\.id))
        #expect(loadedRows(reopened.loadUserAncestorAllowlistResult()).map(\.platformBinary) == [true])
        #expect(loadedRows(reopened.loadUserQuietListResult()) == quietList)
        #expect(loadedRows(reopened.loadUserJailRulesResult()) == jailRules)
        #expect(loadedRows(reopened.loadFeatureFlagsResult()) == flags)
        #expect(loadedRows(reopened.loadBundleUpdaterSignaturesResult()) == updaters)
        #expect(loadedRows(reopened.loadUserDisabledBaselineSigningIDsResult()) == disabledBaseline)
        #expect(isOK(reopened.loadUserJailRulesResult()))
        #expect(isOK(reopened.loadUserDisabledBaselineSigningIDsResult()))
    }

    @Test("loading an empty table writes no signature and no keychain epoch")
    func loadingEmptyTableWritesNothing() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        let result = database.loadUserRulesResult()

        #expect(isOK(result))
        #expect(storedEpoch(database, table: "user_rules") == nil)
        #expect(fixture.ratchetStore.epoch(forTable: "user_rules") == .notFound)
    }

    @Test("a removed signature row loads as suspect when the keychain holds an epoch")
    func removedSignatureRowWithKeychainEpochLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rules = [makeRule()]
        database.saveUserRules(rules)

        database.execute("DELETE FROM data_signatures WHERE table_name = 'user_rules'")
        let result = fixture.openDatabase().loadUserRulesResult()

        #expect(isSuspect(result))
        #expect(loadedRows(result) == rules)
    }

    @Test("an emptied table with its signature row removed loads as suspect when the keychain holds an epoch")
    func emptiedTableWithKeychainEpochLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserJailRules([JailRule(id: UUID(), name: "Jail", source: .user, jailedSignature: ProcessSignature(teamID: "TEAM123456", signingID: "com.example.d"), allowedPathPrefixes: ["/tmp"])])

        database.execute("DELETE FROM user_jail_rules")
        database.execute("DELETE FROM data_signatures WHERE table_name = 'user_jail_rules'")

        #expect(isSuspect(fixture.openDatabase().loadUserJailRulesResult()))
    }

    @Test("seeded feature flags with their signature row removed load as suspect when the keychain holds an epoch")
    func seededFeatureFlagsWithKeychainEpochLoadAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveFeatureFlags(featureFlagsSeededByMigrations)

        database.execute("DELETE FROM data_signatures WHERE table_name = 'feature_flags'")

        #expect(isSuspect(database.loadFeatureFlagsResult()))
    }

    @Test("a table with no signature row loads as never saved when the keychain epoch is unreadable")
    func unsignedEmptyTableWithUnreadableKeychainEpochLoadsAsNeverSaved() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        fixture.ratchetStore.replaceStoredEpoch(.unreadable(errSecInteractionNotAllowed), forTable: "user_rules")

        #expect(isOK(database.loadUserRulesResult()))
    }

    @Test("feature flags seeded by the migrations load as verified on a new database")
    func seededFeatureFlagsLoadAsVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        let result = database.loadFeatureFlagsResult()

        #expect(isOK(result))
        #expect(loadedRows(result) == featureFlagsSeededByMigrations)
    }

    @Test("unsigned feature flags that differ from the seed load as suspect")
    func changedUnsignedFeatureFlagsLoadAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        database.execute("UPDATE feature_flags SET enabled = 1")

        #expect(isSuspect(database.loadFeatureFlagsResult()))
    }

    @Test("a signing failure on the allowlist also rolls back the rules saved with it")
    func combinedSaveRollsBackBothTables() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let originalRules = [makeRule(prefix: "/original")]
        database.saveUserRules(originalRules)

        fixture.signingKey.failSigning(afterSuccessfulSignatures: 1)
        database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .replace([makeRule(prefix: "/replacement")]),
            userAllowlist: .replace([AllowlistEntry(id: UUID(), signingID: "com.example.a", processPath: "", platformBinary: false, teamID: "TEAM123456")]),
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        ))

        #expect(loadedRows(database.loadUserRulesResult()) == originalRules)
        #expect(loadedRows(database.loadUserAllowlistResult()).isEmpty)
    }

    @Test("a signature issue resolution re-signs the replaced tables and leaves kept tables unchanged")
    func signatureIssueResolutionReplacesOnlyNamedTables() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let keptRules = [makeRule(prefix: "/kept")]
        database.saveUserRules(keptRules)
        let jailRules = [JailRule(id: UUID(), name: "Jail", source: .user, jailedSignature: ProcessSignature(teamID: "TEAM123456", signingID: "com.example.d"), allowedPathPrefixes: ["/tmp"])]
        let updaters = [BundleUpdaterSignature(id: UUID(), teamID: "TEAM123456", signingID: "com.example.updater")]
        database.execute("INSERT INTO user_disabled_baseline_allowlist (signing_id) VALUES ('com.apple.suspect')")

        database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .replace([]),
            userQuietList: .replace([]),
            userJailRules: .replace(jailRules),
            bundleUpdaterSignatures: .replace(updaters),
            userDisabledBaselineSigningIDs: .replace([]),
            featureFlags: .keep
        ))
        let reopened = fixture.openDatabase()

        #expect(loadedRows(reopened.loadUserRulesResult()) == keptRules)
        #expect(isOK(reopened.loadUserJailRulesResult()))
        #expect(loadedRows(reopened.loadUserJailRulesResult()) == jailRules)
        #expect(loadedRows(reopened.loadBundleUpdaterSignaturesResult()) == updaters)
        #expect(isOK(reopened.loadUserDisabledBaselineSigningIDsResult()))
        #expect(loadedRows(reopened.loadUserDisabledBaselineSigningIDsResult()).isEmpty)
        #expect(isOK(reopened.loadUserAncestorAllowlistResult()))
        #expect(isOK(reopened.loadUserQuietListResult()))
    }

    @Test("an approved suspect feature flag table loads as verified with its flags after the resolution")
    func approvedSuspectFeatureFlagsLoadAsVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.execute("UPDATE feature_flags SET enabled = 1")
        let suspectFlags = loadedRows(database.loadFeatureFlagsResult())

        database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .replace(suspectFlags)
        ))
        let reloaded = fixture.openDatabase().loadFeatureFlagsResult()

        #expect(isOK(reloaded))
        #expect(loadedRows(reloaded) == suspectFlags)
    }

    @Test("an approved table whose signature row was removed loads as verified after the resolution")
    func approvedTableWithRemovedSignatureRowLoadsAsVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rules = [makeRule()]
        database.saveUserRules(rules)
        database.execute("DELETE FROM data_signatures WHERE table_name = 'user_rules'")

        database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .replace(rules),
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        ))

        #expect(isOK(fixture.openDatabase().loadUserRulesResult()))
    }

    @Test("a signature issue resolution that replaces every table writes each table with its rows")
    func signatureIssueResolutionReplacesEveryTable() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let resolution = ResolutionOfEveryTable()

        database.saveSignatureIssueResolution(resolution.signatureIssueResolution)
        let reopened = fixture.openDatabase()

        #expect(isOK(reopened.loadUserRulesResult()))
        #expect(loadedRows(reopened.loadUserRulesResult()) == resolution.rules)
        #expect(isOK(reopened.loadUserAllowlistResult()))
        #expect(loadedRows(reopened.loadUserAllowlistResult()).map(\.id) == resolution.allowlist.map(\.id))
        #expect(loadedRows(reopened.loadUserAllowlistResult()).map(\.signingID) == resolution.allowlist.map(\.signingID))
        #expect(isOK(reopened.loadUserAncestorAllowlistResult()))
        #expect(loadedRows(reopened.loadUserAncestorAllowlistResult()).map(\.id) == resolution.ancestorAllowlist.map(\.id))
        #expect(loadedRows(reopened.loadUserAncestorAllowlistResult()).map(\.signingID) == resolution.ancestorAllowlist.map(\.signingID))
        #expect(isOK(reopened.loadUserQuietListResult()))
        #expect(loadedRows(reopened.loadUserQuietListResult()) == resolution.quietList)
        #expect(isOK(reopened.loadUserJailRulesResult()))
        #expect(loadedRows(reopened.loadUserJailRulesResult()) == resolution.jailRules)
        #expect(isOK(reopened.loadBundleUpdaterSignaturesResult()))
        #expect(loadedRows(reopened.loadBundleUpdaterSignaturesResult()) == resolution.updaters)
        #expect(isOK(reopened.loadUserDisabledBaselineSigningIDsResult()))
        #expect(loadedRows(reopened.loadUserDisabledBaselineSigningIDsResult()) == resolution.disabledBaselineSigningIDs)
        #expect(isOK(reopened.loadFeatureFlagsResult()))
        #expect(loadedRows(reopened.loadFeatureFlagsResult()) == resolution.featureFlags)
    }

    @Test("a signature issue resolution signs the replaced tables in a fixed order")
    func signatureIssueResolutionSignsTablesInFixedOrder() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let payloadCountBefore = fixture.signingKey.signedPayloads.count

        database.saveSignatureIssueResolution(ResolutionOfEveryTable().signatureIssueResolution)
        let markers = fixture.signingKey.signedPayloads.dropFirst(payloadCountBefore).map(ResolutionOfEveryTable.marker(in:))

        #expect(markers == [
            "order-a-rules",
            "order-b-allowlist",
            "order-c-ancestor",
            "order-d-quiet",
            "order-e-jail",
            "order-f-updater",
            "order-g-baseline",
            "order-h-flags",
        ])
    }

    @Test("a signature issue resolution that keeps every table writes no signature")
    func signatureIssueResolutionThatKeepsEveryTableWritesNothing() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserRules([makeRule()])
        let signaturesBefore = storedSignatureRows(database)
        let payloadCountBefore = fixture.signingKey.signedPayloads.count

        database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        ))

        #expect(storedSignatureRows(database) == signaturesBefore)
        #expect(fixture.signingKey.signedPayloads.count == payloadCountBefore)
    }
}

/// One row per table. Each row holds a marker that names its table, so a
/// signed payload shows which table it covers.
private struct ResolutionOfEveryTable {
    let rules = [FAARule(id: UUID(), protectedPathPrefix: "/order", allowedSignatures: [ProcessSignature(teamID: "TEAM123456", signingID: "order-a-rules")])]
    let allowlist = [AllowlistEntry(id: UUID(), signingID: "order-b-allowlist", processPath: "", platformBinary: false, teamID: "TEAM123456")]
    let ancestorAllowlist = [AncestorAllowlistEntry(id: UUID(), signingID: "order-c-ancestor", processPath: "", platformBinary: false, teamID: "TEAM123456")]
    let quietList = [QuietListEntry(id: UUID(), signingID: "order-d-quiet", processPath: "", platformBinary: false, teamID: "TEAM123456")]
    let jailRules = [JailRule(id: UUID(), name: "Jail", source: .user, jailedSignature: ProcessSignature(teamID: "TEAM123456", signingID: "order-e-jail"), allowedPathPrefixes: ["/tmp"])]
    let updaters = [BundleUpdaterSignature(id: UUID(), teamID: "TEAM123456", signingID: "order-f-updater")]
    let disabledBaselineSigningIDs = ["order-g-baseline"]
    let featureFlags = [FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "order-h-flags", enabled: true)]

    var signatureIssueResolution: SignatureIssueResolution {
        SignatureIssueResolution(
            userRules: .replace(rules),
            userAllowlist: .replace(allowlist),
            userAncestorAllowlist: .replace(ancestorAllowlist),
            userQuietList: .replace(quietList),
            userJailRules: .replace(jailRules),
            bundleUpdaterSignatures: .replace(updaters),
            userDisabledBaselineSigningIDs: .replace(disabledBaselineSigningIDs),
            featureFlags: .replace(featureFlags)
        )
    }

    static func marker(in payload: Data) -> String {
        let text = String(decoding: payload, as: UTF8.self)
        guard let range = text.range(of: "order-[a-h]-[a-z]+", options: .regularExpression) else { return "no marker" }
        return String(text[range])
    }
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

@Suite("Database signing-key ACL migration", .serialized)
struct DatabaseSigningKeyAclMigrationTests {

    @Test("keychain items of another build are replaced with a key and a version of this build")
    func keychainItemsOfAnotherBuildAreReplaced() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().saveUserRules([makeRule()])
        fixture.keyMigration.simulateItemsOfAnotherBuild(status: errSecInteractionNotAllowed)

        _ = fixture.openDatabase()

        #expect(fixture.keyMigration.signingKey == .thisBuild(generation: 2))
        #expect(fixture.keyMigration.recordedVersion == .success(4))
    }

    @Test("keychain items of another build have their epochs removed")
    func keychainItemsOfAnotherBuildHaveTheirEpochsRemoved() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        fixture.openDatabase().saveUserRules([makeRule()])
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
        database.saveUserRules([makeRule()])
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
        fixture.openDatabase().saveUserRules([makeRule()])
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
        fixture.openDatabase().saveUserRules([makeRule()])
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
        fixture.openDatabase().saveUserRules([makeRule()])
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
