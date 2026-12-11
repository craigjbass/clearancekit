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

    func removeAllEpochs() throws(KeychainItemRemovalFailure) {
        lock.withLock { epochs.removeAll() }
    }
}

private struct FakeSigningKeyMigration: SigningKeyMigration {
    let currentAclVersion = 4
    func recordedAclVersion() throws(AclVersionReadFailure) -> Int { currentAclVersion }
    func rotateKey() {}
    func createKeyIfMissing() throws {}
    func recordCurrentAclVersion() {}
    func removeSigningKey() throws(KeychainItemRemovalFailure) {}
    func removeAclVersion() throws(KeychainItemRemovalFailure) {}
}

private struct DatabaseFixture {
    let directory: URL
    let signingKey = FakeSigningKey()
    let ratchetStore = FakeEpochRatchetStore()

    init() {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("DatabaseTests-\(UUID().uuidString)", isDirectory: true)
    }

    func openDatabase() -> Database {
        Database(
            directory: directory,
            signatureService: TableSignatureService(signingKey: signingKey, ratchetStore: ratchetStore),
            keyMigration: FakeSigningKeyMigration()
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

private func makeCELRule(
    title: String = "Protect test folder",
    evaluation: String = "true",
    tests: [CELRuleTestCase] = []
) -> CELRuleDefinition {
    CELRuleDefinition(
        id: UUID(),
        title: title,
        ruleDescription: "Test rule",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/test/protected",
        appliesCondition: nil,
        evaluation: evaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: tests
    )
}

private func storedDefinitionJSON(_ definition: CELRuleDefinition) -> String {
    guard let encoded = try? JSONEncoder().encode(definition) else {
        Issue.record("could not encode CEL rule definition")
        return ""
    }
    return String(decoding: encoded, as: UTF8.self)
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

        database.seedUserRules(rules)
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
        database.seedUserRules([makeRule(prefix: "/a")])

        database.execute("UPDATE user_rules SET allowed_process_paths = '[\"/tmp/evil\"]'")

        #expect(isSuspect(database.loadUserRulesResult()))
    }

    @Test("a keychain epoch above the disk epoch loads as suspect")
    func keychainEpochAboveDiskEpochLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.seedUserRules([makeRule()])

        fixture.ratchetStore.replaceStoredEpoch(.found(99), forTable: "user_rules")

        #expect(isSuspect(database.loadUserRulesResult()))
    }

    @Test("an unreadable keychain epoch loads as suspect")
    func unreadableKeychainEpochLoadsAsSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.seedUserRules([makeRule()])

        fixture.ratchetStore.replaceStoredEpoch(.unreadable(errSecInteractionNotAllowed), forTable: "user_rules")

        #expect(isSuspect(database.loadUserRulesResult()))
    }

    @Test("a committed save writes its epoch to the disk and to the keychain")
    func committedSaveWritesEpochToDiskAndKeychain() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        database.seedUserRules([makeRule()])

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
        database.seedUserRules(original)
        let epochBefore = fixture.ratchetStore.epoch(forTable: "user_rules")

        fixture.signingKey.failSigning()
        #expect(database.seedUserRules([makeRule(prefix: "/replacement")]) == .rolledBack)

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
        database.seedUserRules(rules)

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

    @Test("a signed feature flags table without the CEL shadow mode row still verifies after reopening")
    func signedFeatureFlagsWithoutCELShadowModeRowVerifyAfterReopen() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let savedFlags = [
            FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true),
            FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: false),
            FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: true),
        ]
        fixture.openDatabase().saveFeatureFlags(savedFlags)

        let result = fixture.openDatabase().loadFeatureFlagsResult()

        #expect(isOK(result))
        #expect(loadedRows(result) == savedFlags)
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
        database.seedUserRules(originalRules)

        fixture.signingKey.failSigning(afterSuccessfulSignatures: 1)
        #expect(database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .replace([makeRule(prefix: "/replacement")]),
            userAllowlist: .replace([AllowlistEntry(id: UUID(), signingID: "com.example.a", processPath: "", platformBinary: false, teamID: "TEAM123456")]),
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            userCELRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        )) == .rolledBack)

        #expect(loadedRows(database.loadUserRulesResult()) == originalRules)
        #expect(loadedRows(database.loadUserAllowlistResult()).isEmpty)
    }

    @Test("a signature issue resolution re-signs the replaced tables and leaves kept tables unchanged")
    func signatureIssueResolutionReplacesOnlyNamedTables() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let keptRules = [makeRule(prefix: "/kept")]
        database.seedUserRules(keptRules)
        let jailRules = [JailRule(id: UUID(), name: "Jail", source: .user, jailedSignature: ProcessSignature(teamID: "TEAM123456", signingID: "com.example.d"), allowedPathPrefixes: ["/tmp"])]
        let updaters = [BundleUpdaterSignature(id: UUID(), teamID: "TEAM123456", signingID: "com.example.updater")]
        database.execute("INSERT INTO user_disabled_baseline_allowlist (signing_id) VALUES ('com.apple.suspect')")

        #expect(database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .replace([]),
            userQuietList: .replace([]),
            userJailRules: .replace(jailRules),
            userCELRules: .keep,
            bundleUpdaterSignatures: .replace(updaters),
            userDisabledBaselineSigningIDs: .replace([]),
            featureFlags: .keep
        )) == .committed)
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

    @Test("an approved table whose signature row was removed loads as verified after the resolution")
    func approvedTableWithRemovedSignatureRowLoadsAsVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rules = [makeRule()]
        database.seedUserRules(rules)
        database.execute("DELETE FROM data_signatures WHERE table_name = 'user_rules'")

        #expect(database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .replace(rules),
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            userCELRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        )) == .committed)

        #expect(isOK(fixture.openDatabase().loadUserRulesResult()))
    }

    @Test("user CEL rules round trip through save and reopen")
    func userCELRulesRoundTrip() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rules = [makeCELRule(title: "First"), makeCELRule(title: "Second")]

        database.saveUserCELRules(rules)
        let reopened = fixture.openDatabase()

        let result = reopened.loadUserCELRulesResult()
        #expect(isOK(result))
        #expect(loadedRows(result) == rules)
    }

    @Test("saveUserRuleMigration empties user_rules and signs user_cel_rules")
    func saveUserRuleMigrationEmptiesUserRulesAndSignsCELRules() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.seedUserRules([makeRule(prefix: "/a"), makeRule(prefix: "/b")])
        database.saveUserCELRules([makeCELRule(title: "Existing")])
        let migrated = [makeCELRule(title: "Migrated"), makeCELRule(title: "Existing after")]

        let outcome = database.saveUserRuleMigration(migrated)
        let reopened = fixture.openDatabase()

        #expect(outcome == .committed)

        let userRules = reopened.loadUserRulesResult()
        let celRules = reopened.loadUserCELRulesResult()
        #expect(isOK(userRules))
        #expect(loadedRows(userRules) == [])
        #expect(isOK(celRules))
        #expect(loadedRows(celRules) == migrated)
    }

    @Test("a signing failure in saveUserRuleMigration keeps both tables")
    func saveUserRuleMigrationSigningFailureKeepsBothTables() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let userRules = [makeRule(prefix: "/a")]
        let celRules = [makeCELRule(title: "Existing")]
        database.seedUserRules(userRules)
        database.saveUserCELRules(celRules)

        fixture.signingKey.failSigning(afterSuccessfulSignatures: 1)
        let outcome = database.saveUserRuleMigration([makeCELRule(title: "Migrated")])

        #expect(outcome == .rolledBack)
        #expect(loadedRows(database.loadUserRulesResult()) == userRules)
        #expect(isOK(database.loadUserRulesResult()))
        #expect(loadedRows(database.loadUserCELRulesResult()) == celRules)
        #expect(isOK(database.loadUserCELRulesResult()))
    }

    @Test("a CEL rule with test cases saves and loads with a valid signature")
    func celRuleWithTestCasesRoundTripsWithValidSignature() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let testCase = CELRuleTestCase(
            name: "denied writer",
            event: CELRuleTestEvent(path: "/Users/test/protected/file", access: .write, operation: .create),
            process: CELRuleTestProcess(
                path: "/usr/bin/touch",
                teamID: "",
                signingID: "com.apple.touch",
                ancestors: [CELRuleTestAncestor(path: "/bin/zsh", teamID: "", signingID: "com.apple.zsh")]
            ),
            responsible: nil,
            expected: .deny
        )
        let rules = [makeCELRule(evaluation: "DENY", tests: [testCase])]

        database.saveUserCELRules(rules)
        let reopened = fixture.openDatabase()

        let result = reopened.loadUserCELRulesResult()
        #expect(isOK(result))
        #expect(loadedRows(result) == rules)
    }

    @Test("a changed CEL rule row fails signature verification")
    func changedCELRuleRowFailsVerification() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rule = makeCELRule(evaluation: "false")
        database.saveUserCELRules([rule])
        let changed = CELRuleDefinition(
            id: rule.id,
            title: rule.title,
            ruleDescription: rule.ruleDescription,
            mitreTechniqueIDs: rule.mitreTechniqueIDs,
            appliesPath: rule.appliesPath,
            appliesCondition: rule.appliesCondition,
            evaluation: "true",
            authorizationSessionDuration: rule.authorizationSessionDuration,
            tests: []
        )

        database.execute("UPDATE user_cel_rules SET definition = ?", bindings: [.text(storedDefinitionJSON(changed))])

        let result = database.loadUserCELRulesResult()
        #expect(isSuspect(result))
        #expect(loadedRows(result) == [changed])
    }

    @Test("a CEL rule row that does not decode is skipped and the table loads as suspect")
    func undecodableCELRuleRowIsSkipped() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let kept = makeCELRule(title: "Kept")
        let broken = makeCELRule(title: "Broken")
        database.saveUserCELRules([kept, broken])

        database.execute("UPDATE user_cel_rules SET definition = '{}' WHERE id = ?", bindings: [.text(broken.id.uuidString)])

        let result = database.loadUserCELRulesResult()
        #expect(isSuspect(result))
        #expect(loadedRows(result) == [kept])
    }

    @Test("an added CEL rule row that does not decode makes the table suspect")
    func addedUndecodableCELRuleRowMakesTableSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let signed = makeCELRule(title: "Signed")
        database.saveUserCELRules([signed])

        database.execute("INSERT INTO user_cel_rules (id, definition) VALUES (?, '{}')", bindings: [.text(UUID().uuidString)])

        let result = database.loadUserCELRulesResult()
        #expect(isSuspect(result))
        #expect(loadedRows(result) == [signed])
    }

    @Test("an empty user_cel_rules table with no signature is not suspect")
    func emptyUserCELRulesTableIsNotSuspect() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()

        let result = database.loadUserCELRulesResult()

        #expect(isOK(result))
        #expect(loadedRows(result).isEmpty)
    }

    @Test("upgrade from schema 15 keeps user_rules verified and creates an empty CEL table")
    func upgradeFromSchema15KeepsSignedTablesVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let rules = [makeRule(prefix: "/a")]
        let allowlist = [AllowlistEntry(id: UUID(), signingID: "com.example.a", processPath: "", platformBinary: false, teamID: "TEAM123456")]
        let ancestors = [AncestorAllowlistEntry(id: UUID(), signingID: "com.example.b", processPath: "", platformBinary: true, teamID: "")]
        let quietList = [QuietListEntry(id: UUID(), signingID: "com.example.c", processPath: "", platformBinary: false, teamID: "TEAM123456")]
        let jailRules = [JailRule(id: UUID(), name: "Jail", source: .user, jailedSignature: ProcessSignature(teamID: "TEAM123456", signingID: "com.example.d"), allowedPathPrefixes: ["/tmp"])]
        let flags = [FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true)]
        let updaters = [BundleUpdaterSignature(id: UUID(), teamID: "TEAM123456", signingID: "com.example.updater")]
        let disabledBaseline = ["com.apple.a"]
        database.seedUserRules(rules)
        database.saveUserAllowlist(allowlist)
        database.saveUserAncestorAllowlist(ancestors)
        database.saveUserQuietList(quietList)
        database.saveUserJailRules(jailRules)
        database.saveFeatureFlags(flags)
        database.saveBundleUpdaterSignatures(updaters)
        database.saveUserDisabledBaselineSigningIDs(disabledBaseline)
        database.execute("DROP TABLE user_cel_rules")
        database.execute("DELETE FROM schema_migrations WHERE version = 16")

        let upgraded = fixture.openDatabase()

        #expect(isOK(upgraded.loadUserRulesResult()))
        #expect(loadedRows(upgraded.loadUserRulesResult()) == rules)
        #expect(isOK(upgraded.loadUserAllowlistResult()))
        #expect(isOK(upgraded.loadUserAncestorAllowlistResult()))
        #expect(isOK(upgraded.loadUserQuietListResult()))
        #expect(isOK(upgraded.loadUserJailRulesResult()))
        #expect(isOK(upgraded.loadFeatureFlagsResult()))
        #expect(loadedRows(upgraded.loadFeatureFlagsResult()) == flags)
        #expect(isOK(upgraded.loadBundleUpdaterSignaturesResult()))
        #expect(isOK(upgraded.loadUserDisabledBaselineSigningIDsResult()))
        #expect(isOK(upgraded.loadUserCELRulesResult()))
        #expect(loadedRows(upgraded.loadUserCELRulesResult()).isEmpty)
    }
}
