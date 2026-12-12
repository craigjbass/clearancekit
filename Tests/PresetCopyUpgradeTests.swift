//
//  PresetCopyUpgradeTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import SQLite3

// MARK: - Fakes

private final class FakeSigningKey: PolicySigningKey, @unchecked Sendable {
    private let lock = NSLock()
    private var signingRefused = false

    func failSigning() {
        lock.withLock { signingRefused = true }
    }

    func sign(_ payload: Data) throws -> Data {
        try lock.withLock {
            guard !signingRefused else { throw FakeSigningFailure.refused }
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

private struct UpgradeFixture {
    let directory: URL
    let signingKey = FakeSigningKey()
    let ratchetStore = FakeEpochRatchetStore()

    init() {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("PresetCopyUpgradeTests-\(UUID().uuidString)", isDirectory: true)
    }

    func openDatabase() -> Database {
        Database(
            directory: directory,
            signatureService: TableSignatureService(signingKey: signingKey, ratchetStore: ratchetStore),
            keyMigration: FakeSigningKeyMigration()
        )
    }

    func openRepository(
        _ database: Database,
        currentPresetRules: [UUID: CELRuleDefinition] = rulesByID([currentSafari, currentNotes])
    ) -> PolicyRepository {
        PolicyRepository(
            database: database,
            previousPresetRules: [
                safariRuleID: [previousSafari, betaSafari],
                notesRuleID: [previousNotes]
            ],
            currentPresetRules: currentPresetRules
        )
    }

    func removeDirectory() {
        try? FileManager.default.removeItem(at: directory)
    }
}

// MARK: - Fixture rules

private let safariRuleID = UUID(uuidString: "6A4E1C1B-3B4A-4C38-9D8E-1F0A6F7B2C11")!
private let notesRuleID = UUID(uuidString: "0D9F2E6A-7C51-4B1E-8A3F-5E2B9C4D7A22")!

private func presetRule(id: UUID, path: String, description: String, evaluation: String) -> CELRuleDefinition {
    CELRuleDefinition(
        id: id,
        title: path,
        ruleDescription: description,
        mitreTechniqueIDs: [],
        appliesPath: path,
        appliesCondition: nil,
        evaluation: evaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    )
}

private let previousSafari = presetRule(
    id: safariRuleID,
    path: "/Users/*/Library/Safari",
    description: "",
    evaluation: "process.signature in ['apple:com.apple.Safari'] ? ALLOW : DENY"
)
private let betaSafari = presetRule(
    id: safariRuleID,
    path: "/Users/*/Library/Safari",
    description: "Safari data. Only Safari may open it.",
    evaluation: "process.signature in ['apple:com.apple.Safari'] ? ALLOW : DENY"
)
private let currentSafari = presetRule(
    id: safariRuleID,
    path: "/Users/*/Library/Safari",
    description: "Safari history and bookmarks. Only Safari may open them.",
    evaluation: "process.signature in ['apple:com.apple.Safari'] ? ALLOW : DENY"
)
private let previousNotes = presetRule(
    id: notesRuleID,
    path: "/Users/*/Library/Group Containers/group.com.apple.notes",
    description: "",
    evaluation: "process.signature in ['apple:com.apple.Notes'] ? ALLOW : DENY"
)
private let currentNotes = presetRule(
    id: notesRuleID,
    path: "/Users/*/Library/Group Containers/group.com.apple.notes",
    description: "Notes database. Only Notes may open it.",
    evaluation: "process.signature in ['apple:com.apple.Notes'] ? ALLOW : DENY"
)
private let userRule = presetRule(
    id: UUID(uuidString: "3C7B8D2E-1F4A-4E6B-9C0D-8A5F2B7E1D33")!,
    path: "/Users/alice/secret",
    description: "My own rule",
    evaluation: "DENY"
)

private func rulesByID(_ rules: [CELRuleDefinition]) -> [UUID: CELRuleDefinition] {
    Dictionary(uniqueKeysWithValues: rules.map { ($0.id, $0) })
}

private func edited(_ rule: CELRuleDefinition, evaluation: String) -> CELRuleDefinition {
    presetRule(id: rule.id, path: rule.appliesPath, description: rule.ruleDescription, evaluation: evaluation)
}

private func storedDefinitionJSON(_ definition: CELRuleDefinition) -> String {
    guard let encoded = try? JSONEncoder().encode(definition) else {
        Issue.record("could not encode CEL rule definition")
        return ""
    }
    return String(decoding: encoded, as: UTF8.self)
}

private func userCELRulesEpoch(_ database: Database) -> Int? {
    var epoch: Int?
    database.query("SELECT epoch FROM data_signatures WHERE table_name = 'user_cel_rules'") { stmt in
        epoch = Int(sqlite3_column_int64(stmt, 0))
    }
    return epoch
}

private enum LoadedRows: Equatable {
    case verified([CELRuleDefinition])
    case suspect([CELRuleDefinition])
}

private func loadedUserCELRules(_ database: Database) -> LoadedRows {
    switch database.loadUserCELRulesResult() {
    case .ok(let rows): .verified(rows)
    case .suspect(let rows): .suspect(rows)
    }
}

// MARK: - Tests

@Suite("Preset copy upgrade", .serialized)
struct PresetCopyUpgradeTests {
    @Test("an unchanged copy is upgraded in place")
    func unchangedCopyIsUpgradedInPlace() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([userRule, previousSafari])
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .upgraded(count: 1))
        #expect(repository.userCELRules() == [userRule, currentSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([userRule, currentSafari]))
    }

    @Test("a copy equal to the second frozen version is upgraded in place")
    func copyEqualToSecondFrozenVersionIsUpgraded() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([userRule, betaSafari])
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .upgraded(count: 1))
        #expect(repository.userCELRules() == [userRule, currentSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([userRule, currentSafari]))
    }

    @Test("an edited copy of the second frozen version is kept")
    func editedCopyOfSecondFrozenVersionIsKept() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let editedSafari = edited(betaSafari, evaluation: "ALLOW")
        database.saveUserCELRules([editedSafari])
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .nothingToUpgrade)
        #expect(repository.userCELRules() == [editedSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([editedSafari]))
    }

    @Test("an edited copy is kept")
    func editedCopyIsKept() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let editedSafari = edited(previousSafari, evaluation: "ALLOW")
        database.saveUserCELRules([editedSafari])
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .nothingToUpgrade)
        #expect(repository.userCELRules() == [editedSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([editedSafari]))
    }

    @Test("a copy equal to neither previous nor current is kept")
    func copyEqualToNeitherIsKept() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let other = presetRule(
            id: safariRuleID,
            path: "/Users/*/Library/Safari",
            description: "Changed by the user",
            evaluation: "process.signature in ['TEAM123456:com.example.browser'] ? ALLOW : DENY"
        )
        database.saveUserCELRules([other])
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .nothingToUpgrade)
        #expect(repository.userCELRules() == [other])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([other]))
    }

    @Test("mixed copies upgrade only the unchanged ones")
    func mixedCopiesUpgradeOnlyUnchangedOnes() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        let editedNotes = edited(previousNotes, evaluation: "ALLOW")
        database.saveUserCELRules([editedNotes, userRule, previousSafari])
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .upgraded(count: 1))
        #expect(repository.userCELRules() == [editedNotes, userRule, currentSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([editedNotes, userRule, currentSafari]))
    }

    @Test("no preset copies gives nothingToUpgrade and writes nothing")
    func noPresetCopiesWritesNothing() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([userRule])
        let epochBefore = userCELRulesEpoch(database)
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .nothingToUpgrade)
        #expect(userCELRulesEpoch(database) == epochBefore)
        #expect(repository.userCELRules() == [userRule])
    }

    @Test("a copy whose preset definition did not change gives nothingToUpgrade and writes nothing")
    func unchangedPresetDefinitionWritesNothing() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([previousSafari])
        let epochBefore = userCELRulesEpoch(database)
        let repository = fixture.openRepository(database, currentPresetRules: rulesByID([previousSafari, currentNotes]))

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .nothingToUpgrade)
        #expect(userCELRulesEpoch(database) == epochBefore)
        #expect(repository.userCELRules() == [previousSafari])
    }

    @Test("a second run after an upgrade gives nothingToUpgrade and writes nothing")
    func secondRunWritesNothing() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([previousSafari, previousNotes])
        #expect(fixture.openRepository(database).upgradePresetCopies() == .upgraded(count: 2))
        let epochAfterFirstRun = userCELRulesEpoch(database)
        let restarted = fixture.openRepository(fixture.openDatabase())

        let outcome = restarted.upgradePresetCopies()

        #expect(outcome == .nothingToUpgrade)
        #expect(userCELRulesEpoch(database) == epochAfterFirstRun)
        #expect(restarted.userCELRules() == [currentSafari, currentNotes])
    }

    @Test("a suspect user rule table gives waitingForSignatureResolution")
    func suspectUserRuleTableWaits() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([previousSafari])
        database.execute(
            "UPDATE user_cel_rules SET definition = ?",
            bindings: [.text(storedDefinitionJSON(previousNotes))]
        )
        let epochBefore = userCELRulesEpoch(database)
        let repository = fixture.openRepository(database)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .waitingForSignatureResolution)
        #expect(userCELRulesEpoch(database) == epochBefore)
        #expect(repository.userCELRules() == [])
        #expect(repository.hasPendingSignatureIssue)
    }

    @Test("a rolled-back write gives failed and leaves memory and disk unchanged")
    func rolledBackWriteLeavesStateUnchanged() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([userRule, previousSafari])
        let repository = fixture.openRepository(database)
        fixture.signingKey.failSigning()

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .failed)
        #expect(repository.userCELRules() == [userRule, previousSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([userRule, previousSafari]))
    }

    @Test("an upgrade after an approved signature issue upgrades the restored copy")
    func upgradeAfterApprovedResolutionUpgradesRestoredCopy() {
        let fixture = UpgradeFixture()
        defer { fixture.removeDirectory() }
        let database = fixture.openDatabase()
        database.saveUserCELRules([previousNotes])
        database.execute(
            "UPDATE user_cel_rules SET definition = ?",
            bindings: [.text(storedDefinitionJSON(previousSafari))]
        )
        let repository = fixture.openRepository(database)
        #expect(repository.upgradePresetCopies() == .waitingForSignatureResolution)
        #expect(repository.resolveSignatureIssue(.approve) == .resolved)

        let outcome = repository.upgradePresetCopies()

        #expect(outcome == .upgraded(count: 1))
        #expect(repository.userCELRules() == [currentSafari])
        #expect(loadedUserCELRules(fixture.openDatabase()) == .verified([currentSafari]))
    }
}
