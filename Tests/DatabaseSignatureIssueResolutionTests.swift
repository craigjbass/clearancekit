//
//  DatabaseSignatureIssueResolutionTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import Security
import SQLite3

// MARK: - Fakes

private final class FakeSigningKey: PolicySigningKey, @unchecked Sendable {
    private let lock = NSLock()
    private var recordedPayloads: [Data] = []

    var signedPayloads: [Data] {
        lock.withLock { recordedPayloads }
    }

    func sign(_ payload: Data) throws -> Data {
        lock.withLock {
            recordedPayloads.append(payload)
            return Data(payload.reversed())
        }
    }

    func validity(of signature: Data, for payload: Data) -> SignatureValidity {
        signature == Data(payload.reversed()) ? .valid : .invalid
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

private func makeCELRule(title: String) -> CELRuleDefinition {
    CELRuleDefinition(
        id: UUID(),
        title: title,
        ruleDescription: "Test rule",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/test/protected",
        appliesCondition: nil,
        evaluation: "true",
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    )
}

private func isOK<T>(_ result: DatabaseLoadResult<T>) -> Bool {
    if case .ok = result { return true }
    return false
}

private func loadedRows<T>(_ result: DatabaseLoadResult<T>) -> [T] {
    switch result {
    case .ok(let rows), .suspect(let rows): rows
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
    let celRules = [makeCELRule(title: "order-i-cel")]

    var signatureIssueResolution: SignatureIssueResolution {
        SignatureIssueResolution(
            userRules: .replace(rules),
            userAllowlist: .replace(allowlist),
            userAncestorAllowlist: .replace(ancestorAllowlist),
            userQuietList: .replace(quietList),
            userJailRules: .replace(jailRules),
            userCELRules: .replace(celRules),
            bundleUpdaterSignatures: .replace(updaters),
            userDisabledBaselineSigningIDs: .replace(disabledBaselineSigningIDs),
            featureFlags: .replace(featureFlags)
        )
    }

    static func marker(in payload: Data) -> String {
        let text = String(decoding: payload, as: UTF8.self)
        guard let range = text.range(of: "order-[a-i]-[a-z]+", options: .regularExpression) else { return "no marker" }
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

// MARK: - Tests

@Suite("Database signature issue resolution", .serialized)
struct DatabaseSignatureIssueResolutionTests {

    @Test("an approved suspect feature flag table loads as verified with its flags after the resolution")
    func approvedSuspectFeatureFlagsLoadAsVerified() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.execute("UPDATE feature_flags SET enabled = 1")
        let suspectFlags = loadedRows(database.loadFeatureFlagsResult())

        #expect(database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            userCELRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .replace(suspectFlags)
        )) == .committed)
        let reloaded = fixture.openDatabase().loadFeatureFlagsResult()

        #expect(isOK(reloaded))
        #expect(loadedRows(reloaded) == suspectFlags)
    }

    @Test("a signature issue resolution that replaces every table writes each table with its rows")
    func signatureIssueResolutionReplacesEveryTable() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let resolution = ResolutionOfEveryTable()

        #expect(database.saveSignatureIssueResolution(resolution.signatureIssueResolution) == .committed)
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
        #expect(isOK(reopened.loadUserCELRulesResult()))
        #expect(loadedRows(reopened.loadUserCELRulesResult()) == resolution.celRules)
    }

    @Test("a signature issue resolution signs the replaced tables in a fixed order")
    func signatureIssueResolutionSignsTablesInFixedOrder() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let payloadCountBefore = fixture.signingKey.signedPayloads.count

        #expect(database.saveSignatureIssueResolution(ResolutionOfEveryTable().signatureIssueResolution) == .committed)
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
            "order-i-cel",
        ])
    }

    @Test("a signature issue resolution that keeps every table writes no signature")
    func signatureIssueResolutionThatKeepsEveryTableWritesNothing() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.seedUserRules([makeRule()])
        let signaturesBefore = storedSignatureRows(database)
        let payloadCountBefore = fixture.signingKey.signedPayloads.count

        #expect(database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            userCELRules: .keep,
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        )) == .committed)

        #expect(storedSignatureRows(database) == signaturesBefore)
        #expect(fixture.signingKey.signedPayloads.count == payloadCountBefore)
    }

    @Test("approving a signature issue writes suspect CEL rules back with a new signature")
    func approvingSignatureIssueWritesSuspectCELRulesBack() {
        let fixture = DatabaseFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([makeCELRule(title: "Original")])
        database.execute("DELETE FROM data_signatures WHERE table_name = 'user_cel_rules'")
        let suspectRules = loadedRows(database.loadUserCELRulesResult())

        #expect(database.saveSignatureIssueResolution(SignatureIssueResolution(
            userRules: .keep,
            userAllowlist: .keep,
            userAncestorAllowlist: .keep,
            userQuietList: .keep,
            userJailRules: .keep,
            userCELRules: .replace(suspectRules),
            bundleUpdaterSignatures: .keep,
            userDisabledBaselineSigningIDs: .keep,
            featureFlags: .keep
        )) == .committed)
        let reloaded = fixture.openDatabase().loadUserCELRulesResult()

        #expect(isOK(reloaded))
        #expect(loadedRows(reloaded) == suspectRules)
    }
}
