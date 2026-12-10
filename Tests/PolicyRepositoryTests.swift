//
//  PolicyRepositoryTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakeDatabase

private final class FakeDatabase: PolicyDatabaseProtocol {
    var userRulesResult: DatabaseLoadResult<FAARule> = .ok([]) {
        didSet { userRuleRows = userRulesResult.rows }
    }
    var userAllowlistResult: DatabaseLoadResult<AllowlistEntry> = .ok([])
    var userAncestorAllowlistResult: DatabaseLoadResult<AncestorAllowlistEntry> = .ok([])
    var userJailRulesResult: DatabaseLoadResult<JailRule> = .ok([])
    var userCELRulesResult: DatabaseLoadResult<CELRuleDefinition> = .ok([])
    var featureFlagsResult: DatabaseLoadResult<FeatureFlag> = .ok([])
    var userQuietListResult: DatabaseLoadResult<QuietListEntry> = .ok([])
    var userDisabledBaselineResult: DatabaseLoadResult<String> = .ok([])
    var bundleUpdaterSignaturesResult: DatabaseLoadResult<BundleUpdaterSignature> = .ok([])

    // The rows in user_rules: the loaded rows until a migration or a
    // resolution replaces them.
    private(set) var userRuleRows: [FAARule] = []
    private(set) var savedMigration: [CELRuleDefinition]?
    private(set) var savedAllowlist: [AllowlistEntry] = []
    private(set) var savedAncestorAllowlist: [AncestorAllowlistEntry] = []
    private(set) var savedJailRules: [JailRule] = []
    private(set) var savedCELRules: [CELRuleDefinition] = []
    private(set) var celRuleSaveCount = 0
    private(set) var savedFeatureFlags: [FeatureFlag] = []
    private(set) var savedQuietList: [QuietListEntry] = []
    private(set) var savedUserDisabledBaseline: [String] = []
    var beforeUserCELRulesSave: (() -> Void)?
    var beforeFeatureFlagsSave: (() -> Void)?
    private(set) var savedBundleUpdaterSignatures: [BundleUpdaterSignature] = []
    private(set) var savedResolutions: [SignatureIssueResolution] = []

    func loadUserRulesResult() -> DatabaseLoadResult<FAARule> { userRulesResult }
    func loadUserAllowlistResult() -> DatabaseLoadResult<AllowlistEntry> { userAllowlistResult }
    func loadUserAncestorAllowlistResult() -> DatabaseLoadResult<AncestorAllowlistEntry> { userAncestorAllowlistResult }
    func loadUserJailRulesResult() -> DatabaseLoadResult<JailRule> { userJailRulesResult }
    func loadUserCELRulesResult() -> DatabaseLoadResult<CELRuleDefinition> { userCELRulesResult }
    func loadFeatureFlagsResult() -> DatabaseLoadResult<FeatureFlag> { featureFlagsResult }
    func loadBundleUpdaterSignaturesResult() -> DatabaseLoadResult<BundleUpdaterSignature> { bundleUpdaterSignaturesResult }
    func loadUserQuietListResult() -> DatabaseLoadResult<QuietListEntry> { userQuietListResult }
    // A rolled back migration changes no row, like the real transaction.
    var userRuleMigrationOutcome: TransactionOutcome = .committed
    func saveUserRuleMigration(_ celRules: [CELRuleDefinition]) -> TransactionOutcome {
        requireUniqueIDs(celRules.map(\.id), table: "user_cel_rules")
        guard userRuleMigrationOutcome == .committed else { return userRuleMigrationOutcome }
        savedMigration = celRules
        userRuleRows = []
        savedCELRules = celRules
        return .committed
    }
    func saveUserAllowlist(_ entries: [AllowlistEntry]) { requireUniqueIDs(entries.map(\.id), table: "user_allowlist"); savedAllowlist = entries }
    func saveUserAncestorAllowlist(_ entries: [AncestorAllowlistEntry]) { requireUniqueIDs(entries.map(\.id), table: "user_ancestor_allowlist"); savedAncestorAllowlist = entries }
    func saveUserJailRules(_ rules: [JailRule]) { requireUniqueIDs(rules.map(\.id), table: "user_jail_rules"); savedJailRules = rules }
    func saveUserCELRules(_ rules: [CELRuleDefinition]) {
        requireUniqueIDs(rules.map(\.id), table: "user_cel_rules")
        let hook = beforeUserCELRulesSave
        beforeUserCELRulesSave = nil
        hook?()
        celRuleSaveCount += 1
        savedCELRules = rules
    }
    func saveFeatureFlags(_ flags: [FeatureFlag]) {
        let hook = beforeFeatureFlagsSave
        beforeFeatureFlagsSave = nil
        hook?()
        savedFeatureFlags = flags
    }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) { savedBundleUpdaterSignatures = signatures }
    func saveUserQuietList(_ entries: [QuietListEntry]) { requireUniqueIDs(entries.map(\.id), table: "user_quiet_list"); savedQuietList = entries }

    // The real tables use `id TEXT PRIMARY KEY`, and Database.execute stops
    // opfilter with fatalError on the constraint failure.
    private func requireUniqueIDs(_ ids: [UUID], table: String) {
        guard Set(ids).count != ids.count else { return }
        Issue.record("FakeDatabase: duplicate id saved to \(table)")
    }
    func saveSignatureIssueResolution(_ resolution: SignatureIssueResolution) {
        savedResolutions.append(resolution)
        userRuleRows = resolution.userRules.rows(replacing: userRuleRows)
        savedAllowlist = resolution.userAllowlist.rows(replacing: savedAllowlist)
        savedAncestorAllowlist = resolution.userAncestorAllowlist.rows(replacing: savedAncestorAllowlist)
        savedQuietList = resolution.userQuietList.rows(replacing: savedQuietList)
        savedJailRules = resolution.userJailRules.rows(replacing: savedJailRules)
        savedCELRules = resolution.userCELRules.rows(replacing: savedCELRules)
        savedBundleUpdaterSignatures = resolution.bundleUpdaterSignatures.rows(replacing: savedBundleUpdaterSignatures)
        savedUserDisabledBaseline = resolution.userDisabledBaselineSigningIDs.rows(replacing: savedUserDisabledBaseline)
        savedFeatureFlags = resolution.featureFlags.rows(replacing: savedFeatureFlags)
    }
    func loadUserDisabledBaselineSigningIDsResult() -> DatabaseLoadResult<String> { userDisabledBaselineResult }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: [String]) { savedUserDisabledBaseline = signingIDs }
}

private extension DatabaseLoadResult {
    var rows: [T] {
        switch self {
        case .ok(let rows), .suspect(let rows): rows
        }
    }
}

private extension TableReplacement {
    func rows(replacing currentRows: [Row]) -> [Row] {
        switch self {
        case .keep: currentRows
        case .replace(let rows): rows
        }
    }
}

// MARK: - Factories

private func makeRule(
    id: UUID = UUID(),
    prefix: String = "/protected",
    source: RuleSource = .user
) -> FAARule {
    FAARule(id: id, protectedPathPrefix: prefix, source: source)
}

private func makeEntry(id: UUID = UUID(), signingID: String = "com.example.app") -> AllowlistEntry {
    AllowlistEntry(id: id, signingID: signingID, processPath: "", platformBinary: false, teamID: "")
}

private func makeAncestorEntry(id: UUID = UUID(), signingID: String = "com.example.ancestor") -> AncestorAllowlistEntry {
    AncestorAllowlistEntry(id: id, signingID: signingID, processPath: "", platformBinary: false, teamID: "")
}

private func makeQuietEntry(id: UUID = UUID(), signingID: String = "com.example.noisy") -> QuietListEntry {
    QuietListEntry(id: id, signingID: signingID, processPath: "", platformBinary: false, teamID: "TEAM123")
}

private func replacedIDs<Scope>(_ replacement: TableReplacement<ProcessAllowlistEntry<Scope>>) -> TableReplacement<UUID> {
    switch replacement {
    case .keep: .keep
    case .replace(let entries): .replace(entries.map(\.id))
    }
}

private func makeJailRule() -> JailRule {
    JailRule(
        name: "Jailed tool",
        jailedSignature: ProcessSignature(teamID: "TEAM000001", signingID: "com.example.tool"),
        allowedPathPrefixes: ["/Users/alice"]
    )
}

private func makeBundleUpdater() -> BundleUpdaterSignature {
    BundleUpdaterSignature(id: UUID(), teamID: "TEAM000001", signingID: "com.example.updater")
}

/// Every flag set to the value that the protective defaults do not use.
private func makeLeastProtectiveFeatureFlags() -> [FeatureFlag] {
    [
        FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true),
        FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: false),
        FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: true),
        FeatureFlag(id: FeatureFlagID.auditLogSensitiveFieldsPublic, name: "audit_log_sensitive_fields_public", enabled: true),
        FeatureFlag(id: FeatureFlagID.auditLogAllowDecisionsLogged, name: "audit_log_allow_decisions_logged", enabled: true),
        FeatureFlag(id: FeatureFlagID.mcpQuietListToolsEnabled, name: "mcp_quiet_list_tools_enabled", enabled: true),
        FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: "cel_shadow_mode_enabled", enabled: true),
        FeatureFlag(id: FeatureFlagID.celEngineDecides, name: "cel_engine_decides", enabled: false),
    ]
}

/// A repository whose feature flag table loads as suspect with the least
/// protective value of every flag.
private struct SuspectFeatureFlagsFixture {
    let suspectFlags = makeLeastProtectiveFeatureFlags()
    let database = FakeDatabase()
    let repository: PolicyRepository

    init() {
        database.featureFlagsResult = .suspect(suspectFlags)
        repository = PolicyRepository(database: database)
    }
}

private struct FeatureFlagValues: Equatable {
    let mcpEnabled: Bool
    let bundleProtectionEnabled: Bool
    let advancedModeEnabled: Bool
    let sensitiveFields: AuditLogSensitiveFields
    let allowDecisions: AuditLogAllowDecisions
    let quietListToolsAccess: MCPQuietListToolsAccess
    let celShadowModeEnabled: Bool
    let celEngineDecides: Bool

    static let protective = FeatureFlagValues(
        mcpEnabled: false,
        bundleProtectionEnabled: true,
        advancedModeEnabled: false,
        sensitiveFields: .redacted,
        allowDecisions: .omitted,
        quietListToolsAccess: .disabled,
        celShadowModeEnabled: false,
        celEngineDecides: true
    )

    static let leastProtective = FeatureFlagValues(
        mcpEnabled: true,
        bundleProtectionEnabled: false,
        advancedModeEnabled: true,
        sensitiveFields: .visible,
        allowDecisions: .logged,
        quietListToolsAccess: .enabled,
        celShadowModeEnabled: true,
        celEngineDecides: false
    )
}

private extension FeatureFlagValues {
    init(of repository: PolicyRepository) {
        self.init(
            mcpEnabled: repository.mcpEnabled,
            bundleProtectionEnabled: repository.bundleProtectionEnabled,
            advancedModeEnabled: repository.advancedModeEnabled,
            sensitiveFields: repository.auditLogPrivacySetting().userSensitiveFields,
            allowDecisions: repository.auditLogAllowDecisionsSetting().userAllowDecisions,
            quietListToolsAccess: repository.mcpQuietListToolsAccess,
            celShadowModeEnabled: repository.celShadowModeEnabled,
            celEngineDecides: repository.celEngineDecides
        )
    }
}

// MARK: - PolicyRepositoryTests

@Suite("PolicyRepository")
struct PolicyRepositoryTests {

    // MARK: - Initialisation

    @Test("loads user rules from database on init")
    func loadsUserRulesFromDatabase() {
        let rule = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([rule])

        let repo = PolicyRepository(database: db)

        #expect(enforcedFAARules(of: repo).contains { $0.id == rule.id })
    }

    @Test("loads user allowlist from database on init")
    func loadsUserAllowlistFromDatabase() {
        let entry = makeEntry()
        let db = FakeDatabase()
        db.userAllowlistResult = .ok([entry])

        let repo = PolicyRepository(database: db)

        #expect(repo.mergedAllowlist().contains { $0.id == entry.id })
    }

    @Test("loads user ancestor allowlist from database on init")
    func loadsUserAncestorAllowlistFromDatabase() {
        let entry = makeAncestorEntry()
        let db = FakeDatabase()
        db.userAncestorAllowlistResult = .ok([entry])

        let repo = PolicyRepository(database: db)

        #expect(repo.mergedAncestorAllowlist().contains { $0.id == entry.id })
    }

    @Test("suspect user rules set pending issue flag")
    func suspectUserRulesSetPendingIssue() {
        let rule = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([rule])

        let repo = PolicyRepository(database: db)

        #expect(repo.hasPendingSignatureIssue)
    }

    @Test("suspect user rules keep their protected paths with no allow criteria until resolved")
    func suspectUserRulesAreEnforcedWithNoAllowCriteria() {
        let attacker = ProcessSignature(teamID: "ATTACKER01", signingID: "*")
        let suspect = FAARule(
            protectedPathPrefix: "/Users/alice/.ssh",
            allowedProcessPaths: ["/tmp/attacker"],
            allowedSignatures: [attacker],
            allowedAncestorProcessPaths: ["/tmp/attacker-parent"],
            allowedAncestorSignatures: [attacker],
            enforceOnWriteOnly: true,
            authorizedSignatures: [attacker],
            requiresAuthorization: true,
            doubleStarParentMatching: .stopAtDoubleStar,
            responsibleProcessChecks: []
        )
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspect])

        let repo = PolicyRepository(database: db)

        let expected = FAARule(
            id: suspect.id,
            protectedPathPrefix: "/Users/alice/.ssh",
            source: .user,
            requireValidSigning: true
        )
        #expect(enforcedFAARules(of: repo).filter { $0.id == suspect.id } == [expected])
    }

    @Test("suspect user allowlist sets pending issue flag and clear active entries")
    func suspectUserAllowlistSetsPendingIssue() {
        let entry = makeEntry()
        let db = FakeDatabase()
        db.userAllowlistResult = .suspect([entry])

        let repo = PolicyRepository(database: db)

        #expect(repo.hasPendingSignatureIssue)
        #expect(!repo.mergedAllowlist().contains { $0.id == entry.id })
    }

    @Test("a suspect ancestor allowlist is not applied and sets the pending issue")
    func suspectAncestorAllowlistIsNotAppliedAndSetsPendingIssue() {
        let entry = makeAncestorEntry()
        let db = FakeDatabase()
        db.userAncestorAllowlistResult = .suspect([entry])

        let repo = PolicyRepository(database: db)

        #expect(repo.hasPendingSignatureIssue)
        #expect(repo.mergedAncestorAllowlist().isEmpty)
    }

    @Test("no pending signature issue when all loads succeed")
    func noPendingIssueOnCleanLoad() {
        let repo = PolicyRepository(database: FakeDatabase())

        #expect(!repo.hasPendingSignatureIssue)
        #expect(repo.pendingSignatureIssueNotification() == nil)
    }

    // MARK: - Merged views

    @Test("the enforced FAARules put the builtin policy before managed then user rules")
    func enforcedFAARulesOrder() {
        let managed = makeRule(source: .mdm)
        let user = makeRule(source: .user)
        let db = FakeDatabase()
        db.userRulesResult = .ok([user])
        let repo = PolicyRepository(database: db, managedFAARules: [managed])

        let merged = enforcedFAARules(of: repo)

        let builtinCount = faaPolicy.count
        #expect(merged.count == builtinCount + 2)
        #expect(merged[builtinCount].id == managed.id)
        #expect(merged[builtinCount + 1].id == user.id)
    }

    @Test("mergedAllowlist leaves out baseline entries that the managed preference disables")
    func mergedAllowlistLeavesOutManagedDisabledBaseline() {
        let repo = PolicyRepository(
            database: FakeDatabase(),
            managedDisabledBaselineSigningIDs: ["com.apple.finder"]
        )

        #expect(!repo.mergedAllowlist().contains { $0.signingID == "com.apple.finder" })
    }

    @Test("resync replaces the managed disabled baseline signing IDs")
    func resyncReplacesManagedDisabledBaseline() {
        let repo = PolicyRepository(
            database: FakeDatabase(),
            managedDisabledBaselineSigningIDs: ["com.apple.finder"]
        )

        repo.resync(
            managedFAARules: [],
            managedCELRules: [],
            managedAllowlist: [],
            managedQuietList: [],
            managedJailRules: [],
            xprotectEntries: [],
            managedDisabledBaselineSigningIDs: ["com.apple.lsd"],
            managedAuditLogSensitiveFields: nil,
            managedAuditLogAllowDecisions: nil,
            managedCELEngineManagement: .userSetting
        )

        let signingIDs = repo.mergedAllowlist().map(\.signingID)
        #expect(signingIDs.contains("com.apple.finder"))
        #expect(!signingIDs.contains("com.apple.lsd"))
        #expect(repo.managedDisabledBaselineSigningIDs() == ["com.apple.lsd"])
    }

    @Test("mergedAllowlist leaves out baseline entries that the user disables")
    func mergedAllowlistLeavesOutUserDisabledBaseline() {
        let db = FakeDatabase()
        db.userDisabledBaselineResult = .ok(["com.apple.finder"])

        let repo = PolicyRepository(database: db)

        #expect(!repo.mergedAllowlist().contains { $0.signingID == "com.apple.finder" })
    }

    @Test("a suspect user disabled baseline list disables every baseline entry")
    func suspectUserDisabledBaselineDisablesEveryBaselineEntry() {
        let db = FakeDatabase()
        db.userDisabledBaselineResult = .suspect(["com.apple.finder"])

        let repo = PolicyRepository(database: db)

        #expect(repo.disabledBaselineAllowlist().userSigningIDs == Set(baselineAllowlist.map(\.signingID)))
        #expect(repo.mergedAllowlist().filter { entry in baselineAllowlist.contains { $0.id == entry.id } }.isEmpty)
    }

    @Test("suspect user jail rules stay applied with no allowed path prefixes")
    func suspectUserJailRulesStayAppliedWithNoAllowedPaths() {
        let suspect = JailRule(
            name: "Jailed tool",
            jailedSignature: ProcessSignature(teamID: "TEAM000001", signingID: "com.example.tool"),
            allowedPathPrefixes: ["/Users/alice"]
        )
        let db = FakeDatabase()
        db.userJailRulesResult = .suspect([suspect])

        let repo = PolicyRepository(database: db)

        let expected = JailRule(
            id: suspect.id,
            name: "Jailed tool",
            source: .user,
            jailedSignature: ProcessSignature(teamID: "TEAM000001", signingID: "com.example.tool"),
            allowedPathPrefixes: []
        )
        #expect(repo.mergedJailRules() == [expected])
    }

    @Test("setUserDisabledBaselineSigningIDs saves the signing IDs and changes mergedAllowlist")
    func setUserDisabledBaselineSavesAndApplies() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        repo.setUserDisabledBaselineSigningIDs(["com.apple.lsd"])

        #expect(db.savedUserDisabledBaseline == ["com.apple.lsd"])
        #expect(!repo.mergedAllowlist().contains { $0.signingID == "com.apple.lsd" })
    }

    @Test("disabledBaselineAllowlist reports the managed and the user signing IDs")
    func disabledBaselineAllowlistReportsBothTiers() {
        let db = FakeDatabase()
        db.userDisabledBaselineResult = .ok(["com.apple.lsd"])
        let repo = PolicyRepository(database: db, managedDisabledBaselineSigningIDs: ["com.apple.finder"])

        let disabled = repo.disabledBaselineAllowlist()

        #expect(disabled.managedSigningIDs == ["com.apple.finder"])
        #expect(disabled.userSigningIDs == ["com.apple.lsd"])
    }

    @Test("mergedAllowlist prepends baseline before xprotect then managed then user")
    func mergedAllowlistOrder() {
        let xprotect = makeEntry(signingID: "xprotect.entry")
        let managed = makeEntry(signingID: "managed.entry")
        let user = makeEntry(signingID: "user.entry")

        let repo = PolicyRepository(
            database: FakeDatabase(),
            managedAllowlist: [managed],
            xprotectEntries: [xprotect]
        )
        _ = repo.addAllowlistEntry(user)

        let merged = repo.mergedAllowlist()
        let signingIDs = merged.map(\.signingID)

        let baselineCount = baselineAllowlist.count
        #expect(merged.count == baselineCount + 3)
        #expect(signingIDs[baselineCount] == "xprotect.entry")
        #expect(signingIDs[baselineCount + 1] == "managed.entry")
        #expect(signingIDs[baselineCount + 2] == "user.entry")
    }

    // MARK: - Duplicate IDs

    @Test("addAllowlistEntry with an existing ID is rejected")
    func addAllowlistEntryWithExistingIDIsRejected() {
        let existing = makeEntry(signingID: "com.example.first")
        let db = FakeDatabase()
        db.userAllowlistResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.addAllowlistEntry(makeEntry(id: existing.id, signingID: "com.example.second"))

        #expect(outcome == .duplicateID)
        #expect(repo.mergedAllowlist().filter { $0.id == existing.id }.map(\.signingID) == ["com.example.first"])
    }

    @Test("addAncestorAllowlistEntry with an existing ID is rejected")
    func addAncestorAllowlistEntryWithExistingIDIsRejected() {
        let existing = makeAncestorEntry(signingID: "com.example.first")
        let db = FakeDatabase()
        db.userAncestorAllowlistResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.addAncestorAllowlistEntry(makeAncestorEntry(id: existing.id, signingID: "com.example.second"))

        #expect(outcome == .duplicateID)
        #expect(repo.mergedAncestorAllowlist().filter { $0.id == existing.id }.map(\.signingID) == ["com.example.first"])
    }

    @Test("addQuietListEntry with an existing ID is rejected")
    func addQuietListEntryWithExistingIDIsRejected() {
        let existing = makeQuietEntry(signingID: "com.example.first")
        let db = FakeDatabase()
        db.userQuietListResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.addQuietListEntry(makeQuietEntry(id: existing.id, signingID: "com.example.second"))

        #expect(outcome == .duplicateID)
        #expect(repo.mergedQuietList().filter { $0.id == existing.id } == [existing])
    }

    @Test("addJailRule with an existing ID is rejected")
    func addJailRuleWithExistingIDIsRejected() {
        let existing = JailRule(name: "First", jailedSignature: ProcessSignature(teamID: "TEAM000001", signingID: "com.example.first"))
        let db = FakeDatabase()
        db.userJailRulesResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.addJailRule(JailRule(id: existing.id, name: "Second", jailedSignature: ProcessSignature(teamID: "TEAM000001", signingID: "com.example.second")))

        #expect(outcome == .duplicateID)
        #expect(repo.mergedJailRules() == [existing])
    }

    // MARK: - Allowlist mutations

    @Test("addAllowlistEntry appends and persists")
    func addAllowlistEntryAppendsAndPersists() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)
        let entry = makeEntry()

        _ = repo.addAllowlistEntry(entry)

        #expect(repo.mergedAllowlist().contains { $0.id == entry.id })
        #expect(db.savedAllowlist.contains { $0.id == entry.id })
    }

    @Test("removeAllowlistEntry deletes by ID")
    func removeAllowlistEntryDeletesByID() {
        let entry = makeEntry()
        let db = FakeDatabase()
        db.userAllowlistResult = .ok([entry])
        let repo = PolicyRepository(database: db)

        repo.removeAllowlistEntry(entryID: entry.id)

        #expect(!repo.mergedAllowlist().contains { $0.id == entry.id })
        #expect(db.savedAllowlist.isEmpty)
    }

    // MARK: - Ancestor allowlist mutations

    @Test("addAncestorAllowlistEntry appends and persists")
    func addAncestorAllowlistEntryAppendsAndPersists() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)
        let entry = makeAncestorEntry()

        _ = repo.addAncestorAllowlistEntry(entry)

        #expect(repo.mergedAncestorAllowlist().contains { $0.id == entry.id })
        #expect(db.savedAncestorAllowlist.contains { $0.id == entry.id })
    }

    @Test("removeAncestorAllowlistEntry deletes by ID")
    func removeAncestorAllowlistEntryDeletesByID() {
        let entry = makeAncestorEntry()
        let db = FakeDatabase()
        db.userAncestorAllowlistResult = .ok([entry])
        let repo = PolicyRepository(database: db)

        repo.removeAncestorAllowlistEntry(entryID: entry.id)

        #expect(!repo.mergedAncestorAllowlist().contains { $0.id == entry.id })
        #expect(db.savedAncestorAllowlist.isEmpty)
    }

    // MARK: - Quiet list

    @Test("loads user quiet list from database on init")
    func loadsUserQuietListFromDatabase() {
        let entry = makeQuietEntry()
        let db = FakeDatabase()
        db.userQuietListResult = .ok([entry])

        let repo = PolicyRepository(database: db)

        #expect(repo.mergedQuietList().contains { $0.id == entry.id })
    }

    @Test("a suspect user quiet list is not applied and sets the pending issue")
    func suspectUserQuietListIsNotAppliedAndSetsPendingIssue() {
        let entry = makeQuietEntry()
        let db = FakeDatabase()
        db.userQuietListResult = .suspect([entry])

        let repo = PolicyRepository(database: db)

        #expect(repo.hasPendingSignatureIssue)
        #expect(repo.mergedQuietList().map(\.id) == baselineQuietList.map(\.id))
    }

    @Test("mergedQuietList orders baseline then managed then user")
    func mergedQuietListOrder() {
        let managed = makeQuietEntry(signingID: "managed.noisy")
        let user = makeQuietEntry(signingID: "user.noisy")
        let repo = PolicyRepository(database: FakeDatabase(), managedQuietList: [managed])
        _ = repo.addQuietListEntry(user)

        let merged = repo.mergedQuietList()

        #expect(merged.map(\.id) == baselineQuietList.map(\.id) + [managed.id, user.id])
    }

    @Test("managedQuietList returns only managed entries")
    func managedQuietListReturnsManagedEntries() {
        let managed = makeQuietEntry(signingID: "managed.noisy")
        let repo = PolicyRepository(database: FakeDatabase(), managedQuietList: [managed])

        #expect(repo.managedQuietList() == [managed])
    }

    @Test("managedRules, managedAllowlist and managedJailRules return only the managed tier")
    func managedAccessorsReturnManagedTier() {
        let managedRule = makeRule(prefix: "/managed", source: .mdm)
        let managedEntry = makeEntry(signingID: "managed.app")
        let managedJailRule = JailRule(name: "Managed jail", source: .mdm, jailedSignature: ProcessSignature(teamID: "TEAM123", signingID: "com.example.jailed"), allowedPathPrefixes: ["/tmp"])
        let repo = PolicyRepository(database: FakeDatabase(), managedFAARules: [managedRule], managedAllowlist: [managedEntry], managedJailRules: [managedJailRule])

        #expect(repo.managedFAARules() == [managedRule])
        #expect(repo.managedAllowlist().map(\.id) == [managedEntry.id])
        #expect(repo.managedJailRules() == [managedJailRule])
    }

    @Test("addQuietListEntry appends and persists")
    func addQuietListEntryAppendsAndPersists() {
        let entry = makeQuietEntry()
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        _ = repo.addQuietListEntry(entry)

        #expect(repo.mergedQuietList().contains { $0.id == entry.id })
        #expect(db.savedQuietList == [entry])
    }

    @Test("removeQuietListEntry deletes by ID and persists")
    func removeQuietListEntryDeletesAndPersists() {
        let entry = makeQuietEntry()
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)
        _ = repo.addQuietListEntry(entry)

        repo.removeQuietListEntry(entryID: entry.id)

        #expect(!repo.mergedQuietList().contains { $0.id == entry.id })
        #expect(db.savedQuietList.isEmpty)
    }

    @Test("encodedUserQuietList round-trips through JSON")
    func encodedUserQuietListRoundTrips() throws {
        let entry = makeQuietEntry()
        let repo = PolicyRepository(database: FakeDatabase())
        _ = repo.addQuietListEntry(entry)

        let decoded = try JSONDecoder().decode([QuietListEntry].self, from: repo.encodedUserQuietList() as Data)

        #expect(decoded == [entry])
    }

    @Test("encodedManagedQuietList round-trips through JSON")
    func encodedManagedQuietListRoundTrips() throws {
        let managed = makeQuietEntry(signingID: "managed.noisy")
        let repo = PolicyRepository(database: FakeDatabase(), managedQuietList: [managed])

        let decoded = try JSONDecoder().decode([QuietListEntry].self, from: repo.encodedManagedQuietList() as Data)

        #expect(decoded == [managed])
    }

    // MARK: - Resync

    @Test("resync replaces managed state")
    func resyncReplacesManagedState() {
        let initial = makeRule(prefix: "/before", source: .mdm)
        let repo = PolicyRepository(database: FakeDatabase(), managedFAARules: [initial])
        let replacement = makeRule(prefix: "/after", source: .mdm)

        repo.resync(managedFAARules: [replacement], managedCELRules: [], managedAllowlist: [], managedQuietList: [], managedJailRules: [], xprotectEntries: [], managedDisabledBaselineSigningIDs: [], managedAuditLogSensitiveFields: nil, managedAuditLogAllowDecisions: nil, managedCELEngineManagement: .userSetting)

        let merged = enforcedFAARules(of: repo)
        #expect(!merged.contains { $0.id == initial.id })
        #expect(merged.contains { $0.id == replacement.id })
    }

    @Test("resync replaces the managed quiet list")
    func resyncReplacesManagedQuietList() {
        let initial = makeQuietEntry(signingID: "before.noisy")
        let replacement = makeQuietEntry(signingID: "after.noisy")
        let repo = PolicyRepository(database: FakeDatabase(), managedQuietList: [initial])

        repo.resync(managedFAARules: [], managedCELRules: [], managedAllowlist: [], managedQuietList: [replacement], managedJailRules: [], xprotectEntries: [], managedDisabledBaselineSigningIDs: [], managedAuditLogSensitiveFields: nil, managedAuditLogAllowDecisions: nil, managedCELEngineManagement: .userSetting)

        #expect(repo.managedQuietList() == [replacement])
    }

    @Test("updateXProtectEntries returns true when paths change")
    func updateXProtectEntriesReturnsTrueOnChange() {
        let repo = PolicyRepository(database: FakeDatabase())
        let entry = makeEntry(signingID: "")

        let changed = repo.updateXProtectEntries([entry])

        #expect(changed)
    }

    @Test("updateXProtectEntries returns false when paths are unchanged")
    func updateXProtectEntriesReturnsFalseWhenUnchanged() {
        let entry = makeEntry(signingID: "")
        let repo = PolicyRepository(database: FakeDatabase(), xprotectEntries: [entry])

        let changed = repo.updateXProtectEntries([entry])

        #expect(!changed)
    }

    // MARK: - Persistence order

    @Test("an audit setting change that starts during an audit privacy save leaves both flags on disk")
    func overlappingAuditSettingChangesPersistBothFlags() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)
        let secondChange = DispatchGroup()
        // Same shape as overlappingRuleChangesPersistNewestList: own thread,
        // timed waits. The DispatchQueue.global() version of this test did not
        // finish on the 3-core CI runner and stopped the test run.
        db.beforeFeatureFlagsSave = {
            secondChange.enter()
            Thread {
                repo.setUserAuditLogAllowDecisions(.logged)
                secondChange.leave()
            }.start()
            _ = secondChange.wait(timeout: .now() + .milliseconds(200))
        }

        repo.setUserAuditLogSensitiveFields(.visible)
        let secondChangeOutcome = secondChange.wait(timeout: .now() + .seconds(10))

        #expect(secondChangeOutcome == .success)
        let savedIDs = Set(db.savedFeatureFlags.map(\.id))
        #expect(savedIDs.isSuperset(of: [FeatureFlagID.auditLogSensitiveFieldsPublic, FeatureFlagID.auditLogAllowDecisionsLogged]))
    }

    @Test("a rule change that starts during another save leaves the newest rule list on disk")
    func overlappingRuleChangesPersistNewestList() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)
        let first = makeCELRule(appliesPath: "/first")
        let second = makeCELRule(appliesPath: "/second")
        let secondChange = DispatchGroup()
        // The second change runs on its own thread, and every wait has a
        // timeout. With DispatchQueue.global() and an untimed wait, this test
        // did not finish on the 3-core CI runner and stopped the test run.
        db.beforeUserCELRulesSave = {
            secondChange.enter()
            Thread {
                _ = repo.addCELRule(second)
                secondChange.leave()
            }.start()
            _ = secondChange.wait(timeout: .now() + .milliseconds(200))
        }

        _ = repo.addCELRule(first)
        let secondChangeOutcome = secondChange.wait(timeout: .now() + .seconds(10))

        #expect(secondChangeOutcome == .success)
        #expect(db.savedCELRules.map(\.id) == [first.id, second.id])
    }

    // MARK: - Signature issue resolution

    @Test("resolveSignatureIssue approved restores suspect rules as CEL rules")
    func resolveSignatureIssueApprovedRestoresRules() {
        let suspect = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.userCELRules() == [FAARuleTranslator.definition(for: suspect)])
        #expect(enforcedFAARules(of: repo) == faaPolicy)
        #expect(!repo.hasPendingSignatureIssue)
        #expect(db.userRuleRows == [])
        #expect(db.savedCELRules == [FAARuleTranslator.definition(for: suspect)])
    }

    @Test("resolveSignatureIssue rejected clears user rules")
    func resolveSignatureIssueRejectedClearsRules() {
        let suspect = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(!enforcedFAARules(of: repo).contains { $0.id == suspect.id })
        #expect(!repo.hasPendingSignatureIssue)
        #expect(db.userRuleRows == [])
    }

    @Test("resolveSignatureIssue writes the rules and the allowlist in one save")
    func resolveSignatureIssueWritesBothTablesInOneSave() {
        let suspectRule = makeRule()
        let suspectEntry = makeEntry()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspectRule])
        db.userAllowlistResult = .suspect([suspectEntry])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(db.savedResolutions.count == 1)
        #expect(db.savedResolutions.first?.userRules == .replace([]))
        #expect(db.savedResolutions.first?.userCELRules == .replace([FAARuleTranslator.definition(for: suspectRule)]))
        #expect(db.savedResolutions.first.map { replacedIDs($0.userAllowlist) } == .replace([suspectEntry.id]))
    }

    @Test("resolveSignatureIssue approved restores suspect allowlist")
    func resolveSignatureIssueApprovedRestoresAllowlist() {
        let suspect = makeEntry()
        let db = FakeDatabase()
        db.userAllowlistResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.mergedAllowlist().contains { $0.id == suspect.id })
        #expect(!repo.hasPendingSignatureIssue)
    }

    @Test("approve of a suspect allowlist keeps the migrated user rules")
    func approveOfSuspectAllowlistKeepsVerifiedRules() {
        let verifiedRule = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([verifiedRule])
        db.userAllowlistResult = .suspect([makeEntry()])
        let repo = PolicyRepository(database: db)
        _ = repo.migrateUserRulesToCEL()

        repo.resolveSignatureIssue(.approve)

        #expect(repo.userCELRules() == [FAARuleTranslator.definition(for: verifiedRule)])
        #expect(db.savedResolutions.first?.userRules == .keep)
        #expect(db.savedResolutions.first?.userCELRules == .keep)
    }

    @Test("reject of a suspect jail rule table keeps the verified user rules and allowlist")
    func rejectOfSuspectJailRulesKeepsVerifiedTables() {
        let verifiedRule = makeRule()
        let verifiedEntry = makeEntry()
        let db = FakeDatabase()
        db.userRulesResult = .ok([verifiedRule])
        db.userAllowlistResult = .ok([verifiedEntry])
        db.userJailRulesResult = .suspect([makeJailRule()])
        let repo = PolicyRepository(database: db)
        _ = repo.migrateUserRulesToCEL()

        repo.resolveSignatureIssue(.reject)

        #expect(repo.userCELRules() == [FAARuleTranslator.definition(for: verifiedRule)])
        #expect(repo.mergedAllowlist().contains { $0.id == verifiedEntry.id })
        #expect(db.savedResolutions.first?.userRules == .keep)
        #expect(db.savedResolutions.first.map { replacedIDs($0.userAllowlist) } == .keep)
    }

    @Test("approve of suspect jail rules re-signs them and applies their allowed paths")
    func approveOfSuspectJailRulesAppliesThem() {
        let suspect = makeJailRule()
        let db = FakeDatabase()
        db.userJailRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.mergedJailRules() == [suspect])
        #expect(db.savedJailRules == [suspect])
        #expect(!repo.hasPendingSignatureIssue)
    }

    @Test("reject of suspect jail rules removes them and writes an empty table")
    func rejectOfSuspectJailRulesRemovesThem() {
        let db = FakeDatabase()
        db.userJailRulesResult = .suspect([makeJailRule()])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(repo.mergedJailRules().isEmpty)
        #expect(db.savedResolutions.first?.userJailRules == .replace([]))
        #expect(!repo.hasPendingSignatureIssue)
    }

    @Test("approve of a suspect ancestor allowlist re-signs it and applies it")
    func approveOfSuspectAncestorAllowlistAppliesIt() {
        let suspect = makeAncestorEntry()
        let db = FakeDatabase()
        db.userAncestorAllowlistResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.mergedAncestorAllowlist().map(\.id) == [suspect.id])
        #expect(db.savedResolutions.first.map { replacedIDs($0.userAncestorAllowlist) } == .replace([suspect.id]))
    }

    @Test("reject of a suspect ancestor allowlist writes an empty table")
    func rejectOfSuspectAncestorAllowlistWritesEmptyTable() {
        let db = FakeDatabase()
        db.userAncestorAllowlistResult = .suspect([makeAncestorEntry()])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(repo.mergedAncestorAllowlist().isEmpty)
        #expect(db.savedResolutions.first.map { replacedIDs($0.userAncestorAllowlist) } == .replace([]))
    }

    @Test("approve of a suspect quiet list re-signs it and applies it")
    func approveOfSuspectQuietListAppliesIt() {
        let suspect = makeQuietEntry()
        let db = FakeDatabase()
        db.userQuietListResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.mergedQuietList().contains { $0.id == suspect.id })
        #expect(db.savedQuietList == [suspect])
    }

    @Test("reject of a suspect quiet list writes an empty table")
    func rejectOfSuspectQuietListWritesEmptyTable() {
        let suspect = makeQuietEntry()
        let db = FakeDatabase()
        db.userQuietListResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(!repo.mergedQuietList().contains { $0.id == suspect.id })
        #expect(db.savedResolutions.first?.userQuietList == .replace([]))
    }

    @Test("a suspect bundle updater table is not applied and sets the pending issue")
    func suspectBundleUpdatersAreNotAppliedAndSetPendingIssue() {
        let db = FakeDatabase()
        db.bundleUpdaterSignaturesResult = .suspect([makeBundleUpdater()])

        let repo = PolicyRepository(database: db)

        #expect(repo.bundleUpdaterSignatures().isEmpty)
        #expect(repo.hasPendingSignatureIssue)
    }

    @Test("approve of suspect bundle updaters re-signs them and applies them")
    func approveOfSuspectBundleUpdatersAppliesThem() {
        let suspect = makeBundleUpdater()
        let db = FakeDatabase()
        db.bundleUpdaterSignaturesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.bundleUpdaterSignatures() == [suspect])
        #expect(db.savedBundleUpdaterSignatures == [suspect])
    }

    @Test("reject of suspect bundle updaters writes an empty table")
    func rejectOfSuspectBundleUpdatersWritesEmptyTable() {
        let db = FakeDatabase()
        db.bundleUpdaterSignaturesResult = .suspect([makeBundleUpdater()])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(repo.bundleUpdaterSignatures().isEmpty)
        #expect(db.savedResolutions.first?.bundleUpdaterSignatures == .replace([]))
    }

    @Test("a suspect user disabled baseline list sets the pending issue")
    func suspectUserDisabledBaselineSetsPendingIssue() {
        let db = FakeDatabase()
        db.userDisabledBaselineResult = .suspect(["com.apple.finder"])

        let repo = PolicyRepository(database: db)

        #expect(repo.hasPendingSignatureIssue)
    }

    @Test("approve of a suspect user disabled baseline list re-signs it and applies it")
    func approveOfSuspectDisabledBaselineAppliesIt() {
        let db = FakeDatabase()
        db.userDisabledBaselineResult = .suspect(["com.apple.finder"])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.disabledBaselineAllowlist().userSigningIDs == ["com.apple.finder"])
        #expect(db.savedUserDisabledBaseline == ["com.apple.finder"])
    }

    @Test("reject of a suspect user disabled baseline list writes an empty list")
    func rejectOfSuspectDisabledBaselineWritesEmptyList() {
        let db = FakeDatabase()
        db.userDisabledBaselineResult = .suspect(["com.apple.finder"])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(repo.disabledBaselineAllowlist().userSigningIDs.isEmpty)
        #expect(db.savedResolutions.first?.userDisabledBaselineSigningIDs == .replace([]))
    }

    @Test("a suspect feature flag table sets the pending issue and uses the protective values")
    func suspectFeatureFlagsSetPendingIssue() {
        let fixture = SuspectFeatureFlagsFixture()

        #expect(fixture.repository.hasPendingSignatureIssue)
        #expect(FeatureFlagValues(of: fixture.repository) == .protective)
    }

    @Test("approve of suspect feature flags re-signs them and applies them")
    func approveOfSuspectFeatureFlagsAppliesThem() {
        let fixture = SuspectFeatureFlagsFixture()

        fixture.repository.resolveSignatureIssue(.approve)

        #expect(fixture.repository.hasPendingSignatureIssue == false)
        #expect(fixture.database.savedResolutions.first?.featureFlags == .replace(fixture.suspectFlags))
        #expect(FeatureFlagValues(of: fixture.repository) == .leastProtective)
    }

    @Test("reject of suspect feature flags writes an empty table and keeps the protective values")
    func rejectOfSuspectFeatureFlagsWritesEmptyTable() {
        let fixture = SuspectFeatureFlagsFixture()

        fixture.repository.resolveSignatureIssue(.reject)

        #expect(fixture.repository.hasPendingSignatureIssue == false)
        #expect(fixture.database.savedResolutions.first?.featureFlags == .replace([]))
        #expect(FeatureFlagValues(of: fixture.repository) == .protective)
    }

    @Test("a resolution of another suspect table keeps the verified feature flags")
    func resolutionOfAnotherTableKeepsVerifiedFeatureFlags() {
        let flags = makeLeastProtectiveFeatureFlags()
        let db = FakeDatabase()
        db.featureFlagsResult = .ok(flags)
        db.userRulesResult = .suspect([makeRule()])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(db.savedResolutions.first?.featureFlags == .keep)
        #expect(repo.mcpEnabled == true)
        #expect(repo.advancedModeEnabled == true)
    }

    @Test("the pending notification carries the suspect contents of every table")
    func pendingNotificationCarriesEveryTable() throws {
        let jailRule = makeJailRule()
        let ancestor = makeAncestorEntry()
        let quiet = makeQuietEntry()
        let updater = makeBundleUpdater()
        let db = FakeDatabase()
        db.userJailRulesResult = .suspect([jailRule])
        db.userAncestorAllowlistResult = .suspect([ancestor])
        db.userQuietListResult = .suspect([quiet])
        db.bundleUpdaterSignaturesResult = .suspect([updater])
        db.userDisabledBaselineResult = .suspect(["com.apple.finder"])
        db.featureFlagsResult = .suspect(makeLeastProtectiveFeatureFlags())
        let repo = PolicyRepository(database: db)

        let notification = try #require(repo.pendingSignatureIssueNotification())

        let decoder = JSONDecoder()
        #expect(try decoder.decode([JailRule].self, from: try #require(notification.suspectJailRulesData) as Data) == [jailRule])
        #expect(try decoder.decode([AncestorAllowlistEntry].self, from: try #require(notification.suspectAncestorAllowlistData) as Data).map(\.id) == [ancestor.id])
        #expect(try decoder.decode([QuietListEntry].self, from: try #require(notification.suspectQuietListData) as Data) == [quiet])
        #expect(try decoder.decode([BundleUpdaterSignature].self, from: try #require(notification.suspectBundleUpdaterSignaturesData) as Data) == [updater])
        #expect(try decoder.decode([String].self, from: try #require(notification.suspectDisabledBaselineSigningIDsData) as Data) == ["com.apple.finder"])
        #expect(try decoder.decode([FeatureFlag].self, from: try #require(notification.suspectFeatureFlagsData) as Data) == makeLeastProtectiveFeatureFlags())
    }

    @Test("pendingSignatureIssueNotification returns nil when no issue pending")
    func pendingNotificationNilWhenNoIssue() {
        let repo = PolicyRepository(database: FakeDatabase())

        #expect(repo.pendingSignatureIssueNotification() == nil)
    }

    @Test("pendingSignatureIssueNotification returns notification when issue pending")
    func pendingNotificationPresentWhenIssuePending() {
        let suspect = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        #expect(repo.pendingSignatureIssueNotification() != nil)
    }

    // MARK: - Encoded views

    @Test("encodedUserRules is an empty list because user rules are CEL rules")
    func encodedUserRulesIsEmpty() throws {
        let db = FakeDatabase()
        db.userRulesResult = .ok([makeRule()])
        let repo = PolicyRepository(database: db)

        let data = repo.encodedUserRules() as Data
        let decoded = try JSONDecoder().decode([FAARule].self, from: data)

        #expect(decoded == [])
    }

    @Test("encodedManagedRules round-trips through JSON")
    func encodedManagedRulesRoundTrips() throws {
        let managed = makeRule(source: .mdm)
        let repo = PolicyRepository(database: FakeDatabase(), managedFAARules: [managed])

        let data = repo.encodedManagedRules() as Data
        let decoded = try JSONDecoder().decode([FAARule].self, from: data)

        #expect(decoded.contains { $0.id == managed.id })
    }
}

// MARK: - Feature flags

private let existingAdvancedModeFlag = FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: true)

private struct FeatureFlagChange {
    let repository: PolicyRepository
    let savedFlags: [FeatureFlag]
}

private func changeFeatureFlag(
    from storedFlags: DatabaseLoadResult<FeatureFlag> = .ok([existingAdvancedModeFlag]),
    by change: (PolicyRepository) -> Void
) -> FeatureFlagChange {
    let db = FakeDatabase()
    db.featureFlagsResult = storedFlags
    let repository = PolicyRepository(database: db)
    change(repository)
    return FeatureFlagChange(repository: repository, savedFlags: db.savedFeatureFlags)
}

@Suite("PolicyRepository feature flags")
struct PolicyRepositoryFeatureFlagTests {
    private let mcpServerOff = FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: false)
    private let bundleProtectionOn = FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: true)
    private let advancedModeOff = FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: false)

    @Test("enabling the MCP server saves its flag with the other flags")
    func setMCPEnabledSavesFlag() {
        let change = changeFeatureFlag { $0.setMCPEnabled(true) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true),
        ])
        #expect(change.repository.mcpEnabled)
    }

    @Test("turning bundle protection off saves its flag with the other flags")
    func setBundleProtectionEnabledSavesFlag() {
        let change = changeFeatureFlag { $0.setBundleProtectionEnabled(false) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: false),
        ])
        #expect(!change.repository.bundleProtectionEnabled)
    }

    @Test("enabling advanced mode saves its flag with the other flags")
    func setAdvancedModeEnabledSavesFlag() {
        let change = changeFeatureFlag(from: .ok([mcpServerOff])) { $0.setAdvancedModeEnabled(true) }

        #expect(change.savedFlags == [
            mcpServerOff,
            FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: true),
        ])
        #expect(change.repository.advancedModeEnabled)
    }

    @Test("a setter replaces its stored flag in place")
    func setterReplacesStoredFlagInPlace() {
        let change = changeFeatureFlag(from: .ok([mcpServerOff, bundleProtectionOn, advancedModeOff])) {
            $0.setBundleProtectionEnabled(false)
        }

        #expect(change.savedFlags == [
            mcpServerOff,
            FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: false),
            advancedModeOff,
        ])
    }

    @Test("the audit log setter replaces its stored flag in place")
    func auditLogSetterReplacesStoredFlagInPlace() {
        let redacted = FeatureFlag(id: FeatureFlagID.auditLogSensitiveFieldsPublic, name: "audit_log_sensitive_fields_public", enabled: false)
        let change = changeFeatureFlag(from: .ok([redacted, advancedModeOff])) {
            $0.setUserAuditLogSensitiveFields(.visible)
        }

        #expect(change.savedFlags == [
            FeatureFlag(id: FeatureFlagID.auditLogSensitiveFieldsPublic, name: "audit_log_sensitive_fields_public", enabled: true),
            advancedModeOff,
        ])
    }

    @Test("a setter after a suspect feature flag table saves the safe defaults with the change")
    func setterAfterSuspectTableSavesSafeDefaults() {
        let change = changeFeatureFlag(from: .suspect([])) { $0.setMCPEnabled(true) }

        #expect(change.savedFlags == [
            FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true),
            bundleProtectionOn,
            advancedModeOff,
            FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: "cel_shadow_mode_enabled", enabled: false),
            FeatureFlag(id: FeatureFlagID.celEngineDecides, name: "cel_engine_decides", enabled: true),
        ])
    }
}

// MARK: - Audit log privacy

@Suite("PolicyRepository audit log privacy")
struct PolicyRepositoryAuditLogPrivacyTests {
    private let auditLogFlagID = FeatureFlagID.auditLogSensitiveFieldsPublic

    @Test("sensitive fields are redacted when the database has no audit log flag")
    func redactedWithoutFlag() {
        let repo = PolicyRepository(database: FakeDatabase())

        #expect(repo.auditLogPrivacySetting() == AuditLogPrivacySetting(managedSensitiveFields: nil, userSensitiveFields: .redacted))
    }

    @Test("an enabled audit log flag makes the user setting visible")
    func enabledFlagLoadsVisible() {
        let db = FakeDatabase()
        db.featureFlagsResult = .ok([FeatureFlag(id: auditLogFlagID, name: "audit_log_sensitive_fields_public", enabled: true)])

        let repo = PolicyRepository(database: db)

        #expect(repo.auditLogPrivacySetting().userSensitiveFields == .visible)
    }

    @Test("a suspect feature flag table keeps the sensitive fields redacted")
    func suspectFlagsKeepRedacted() {
        let db = FakeDatabase()
        db.featureFlagsResult = .suspect([FeatureFlag(id: auditLogFlagID, name: "audit_log_sensitive_fields_public", enabled: true)])

        let repo = PolicyRepository(database: db)

        #expect(repo.auditLogPrivacySetting().userSensitiveFields == .redacted)
    }

    @Test("setting the user value saves the audit log flag with the other flags")
    func setUserValueSavesFlag() {
        let change = changeFeatureFlag { $0.setUserAuditLogSensitiveFields(.visible) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: auditLogFlagID, name: "audit_log_sensitive_fields_public", enabled: true),
        ])
        #expect(change.repository.auditLogPrivacySetting().userSensitiveFields == .visible)
    }

    @Test("the managed value from init and resync is part of the setting")
    func managedValueFromInitAndResync() {
        let repo = PolicyRepository(database: FakeDatabase(), managedAuditLogSensitiveFields: .visible)
        #expect(repo.auditLogPrivacySetting().managedSensitiveFields == .visible)

        repo.resync(
            managedFAARules: [],
            managedCELRules: [],
            managedAllowlist: [],
            managedQuietList: [],
            managedJailRules: [],
            xprotectEntries: [],
            managedDisabledBaselineSigningIDs: [],
            managedAuditLogSensitiveFields: nil,
            managedAuditLogAllowDecisions: nil,
            managedCELEngineManagement: .userSetting
        )

        #expect(repo.auditLogPrivacySetting().managedSensitiveFields == nil)
    }
}

// MARK: - Audit log allow decisions

@Suite("PolicyRepository audit log allow decisions")
struct PolicyRepositoryAuditLogAllowDecisionsTests {
    private let allowDecisionsFlagID = FeatureFlagID.auditLogAllowDecisionsLogged

    @Test("allow decisions are omitted when the database has no allow decisions flag")
    func omittedWithoutFlag() {
        let repo = PolicyRepository(database: FakeDatabase())

        #expect(repo.auditLogAllowDecisionsSetting() == AuditLogAllowDecisionsSetting(managedAllowDecisions: nil, userAllowDecisions: .omitted))
    }

    @Test("an enabled allow decisions flag makes the user setting logged")
    func enabledFlagLoadsLogged() {
        let db = FakeDatabase()
        db.featureFlagsResult = .ok([FeatureFlag(id: allowDecisionsFlagID, name: "audit_log_allow_decisions_logged", enabled: true)])

        let repo = PolicyRepository(database: db)

        #expect(repo.auditLogAllowDecisionsSetting().userAllowDecisions == .logged)
    }

    @Test("a suspect feature flag table keeps allow decisions omitted")
    func suspectFlagsKeepOmitted() {
        let db = FakeDatabase()
        db.featureFlagsResult = .suspect([FeatureFlag(id: allowDecisionsFlagID, name: "audit_log_allow_decisions_logged", enabled: true)])

        let repo = PolicyRepository(database: db)

        #expect(repo.auditLogAllowDecisionsSetting().userAllowDecisions == .omitted)
    }

    @Test("setting the user value saves the allow decisions flag with the other flags")
    func setUserValueSavesFlag() {
        let change = changeFeatureFlag { $0.setUserAuditLogAllowDecisions(.logged) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: allowDecisionsFlagID, name: "audit_log_allow_decisions_logged", enabled: true),
        ])
        #expect(change.repository.auditLogAllowDecisionsSetting().userAllowDecisions == .logged)
    }

    @Test("setting the user value twice keeps one allow decisions flag")
    func setUserValueTwiceKeepsOneFlag() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        repo.setUserAuditLogAllowDecisions(.logged)
        repo.setUserAuditLogAllowDecisions(.omitted)

        #expect(db.savedFeatureFlags == [
            FeatureFlag(id: allowDecisionsFlagID, name: "audit_log_allow_decisions_logged", enabled: false),
        ])
    }

    @Test("the managed value from init and resync is part of the setting")
    func managedValueFromInitAndResync() {
        let repo = PolicyRepository(database: FakeDatabase(), managedAuditLogAllowDecisions: .logged)
        #expect(repo.auditLogAllowDecisionsSetting().managedAllowDecisions == .logged)

        repo.resync(
            managedFAARules: [],
            managedCELRules: [],
            managedAllowlist: [],
            managedQuietList: [],
            managedJailRules: [],
            xprotectEntries: [],
            managedDisabledBaselineSigningIDs: [],
            managedAuditLogSensitiveFields: nil,
            managedAuditLogAllowDecisions: nil,
            managedCELEngineManagement: .userSetting
        )

        #expect(repo.auditLogAllowDecisionsSetting().managedAllowDecisions == nil)
    }
}

// MARK: - CEL shadow mode

@Suite("PolicyRepository CEL shadow mode")
struct PolicyRepositoryCELShadowModeTests {
    @Test("shadow mode is disabled when the database has no flag")
    func disabledWithoutFlag() {
        let repo = PolicyRepository(database: FakeDatabase())

        #expect(repo.celShadowModeEnabled == false)
    }

    @Test("shadow mode reads the stored flag")
    func readsStoredFlag() {
        let db = FakeDatabase()
        db.featureFlagsResult = .ok([FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: "cel_shadow_mode_enabled", enabled: true)])

        #expect(PolicyRepository(database: db).celShadowModeEnabled)
    }

    @Test("shadow mode is disabled when the flags table is suspect")
    func disabledWhenSuspect() {
        let fixture = SuspectFeatureFlagsFixture()

        #expect(fixture.repository.celShadowModeEnabled == false)
    }

    @Test("setting shadow mode updates the value and saves the flag with the other flags")
    func setterSavesFlag() {
        let change = changeFeatureFlag { $0.setCELShadowModeEnabled(true) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: "cel_shadow_mode_enabled", enabled: true),
        ])
        #expect(change.repository.celShadowModeEnabled)
    }

    @Test("shadow mode set to true is read back after a reload")
    func setValueSurvivesReload() {
        let db = FakeDatabase()
        PolicyRepository(database: db).setCELShadowModeEnabled(true)
        db.featureFlagsResult = .ok(db.savedFeatureFlags)

        #expect(PolicyRepository(database: db).celShadowModeEnabled)
    }
}

// MARK: - CEL engine flag

@Suite("PolicyRepository CEL engine flag")
struct PolicyRepositoryCELEngineFlagTests {
    @Test("celEngineDecides reads true when the row is missing")
    func readsTrueWhenRowIsMissing() {
        let repo = PolicyRepository(database: FakeDatabase())

        #expect(repo.celEngineDecides)
    }

    @Test("setCELEngineDecides(false) writes the row and reads false")
    func setterWritesRowAndReadsFalse() {
        let change = changeFeatureFlag { #expect($0.setCELEngineDecides(false) == .saved) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: FeatureFlagID.celEngineDecides, name: "cel_engine_decides", enabled: false),
        ])
        #expect(change.repository.celEngineDecides == false)
    }

    @Test("a suspect feature flag table gives celEngineDecides true")
    func suspectTableGivesTrue() {
        let fixture = SuspectFeatureFlagsFixture()

        #expect(fixture.repository.celEngineDecides)
    }

    private static let storedEngineOff = FeatureFlag(id: FeatureFlagID.celEngineDecides, name: "cel_engine_decides", enabled: false)

    private func repository(storedFlags: [FeatureFlag], management: CELEngineManagement) -> (repository: PolicyRepository, database: FakeDatabase) {
        let db = FakeDatabase()
        db.featureFlagsResult = .ok(storedFlags)
        return (PolicyRepository(database: db, managedCELEngineManagement: management), db)
    }

    private func resync(_ repository: PolicyRepository, management: CELEngineManagement) {
        repository.resync(
            managedFAARules: [],
            managedCELRules: [],
            managedAllowlist: [],
            managedQuietList: [],
            managedJailRules: [],
            xprotectEntries: [],
            managedDisabledBaselineSigningIDs: [],
            managedAuditLogSensitiveFields: nil,
            managedAuditLogAllowDecisions: nil,
            managedCELEngineManagement: management
        )
    }

    @Test("a profile lock gives celEngineDecides true when the stored flag is false")
    func profileLockOverridesStoredFalse() {
        let locked = repository(storedFlags: [Self.storedEngineOff], management: .lockedOnByProfile)

        #expect(locked.repository.celEngineDecides)
        #expect(locked.repository.celEngineManagement == .lockedOnByProfile)
    }

    @Test("a profile lock refuses setCELEngineDecides(false) and saves nothing")
    func profileLockRefusesTurningOff() {
        let locked = repository(storedFlags: [], management: .lockedOnByProfile)

        let saveResult = locked.repository.setCELEngineDecides(false)

        #expect(saveResult == .refusedByManagedSetting)
        #expect(locked.database.savedFeatureFlags.isEmpty)
        #expect(locked.repository.celEngineDecides)
    }

    @Test("without a profile lock the stored flag decides")
    func noProfileLockUsesStoredFlag() {
        let unmanaged = repository(storedFlags: [Self.storedEngineOff], management: .userSetting)

        #expect(unmanaged.repository.celEngineDecides == false)
        #expect(unmanaged.repository.celEngineManagement == .userSetting)
    }

    @Test("resync picks up a profile lock that is added and then removed")
    func resyncPicksUpChangedLock() {
        let fixture = repository(storedFlags: [Self.storedEngineOff], management: .userSetting)

        resync(fixture.repository, management: .lockedOnByProfile)
        let decidesWhileLocked = fixture.repository.celEngineDecides
        resync(fixture.repository, management: .userSetting)

        #expect(decidesWhileLocked)
        #expect(fixture.repository.celEngineDecides == false)
    }
}

// MARK: - CEL rules

private let celRuleSessionDuration: TimeInterval = 300

private func enforcedFAARules(of repository: PolicyRepository) -> [FAARule] {
    repository.legacyEngineRules()
}

private func makeCELRule(
    id: UUID = UUID(),
    appliesPath: String = "/etc/pam.d",
    appliesCondition: String? = "access == WRITE",
    evaluation: String = "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY",
    authorizationSessionDuration: TimeInterval = celRuleSessionDuration
) -> CELRuleDefinition {
    CELRuleDefinition(
        id: id,
        title: "Protect PAM configuration",
        ruleDescription: "Only Apple installers may change /etc/pam.d.",
        mitreTechniqueIDs: [],
        appliesPath: appliesPath,
        appliesCondition: appliesCondition,
        evaluation: evaluation,
        authorizationSessionDuration: authorizationSessionDuration,
        tests: []
    )
}

/// Enough exact signatures that the translated CEL source is longer than the lexer accepts.
private func makeRuleWithTooLongCELSource(id: UUID = UUID()) -> FAARule {
    let signatureCount = CELLexer.maximumSourceLength / 16
    let signatures = (0..<signatureCount).map { index in
        ProcessSignature(teamID: "TEAM\(index)X", signingID: "com.example.app\(index)")
    }
    return FAARule(id: id, protectedPathPrefix: "/protected", allowedSignatures: signatures)
}

@Suite("PolicyRepository CEL rules")
struct PolicyRepositoryCELRuleTests {
    @Test("addCELRule saves a definition that compiles")
    func addSavesCompilingDefinition() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)
        let definition = makeCELRule()

        let outcome = repo.addCELRule(definition)

        #expect(outcome == .saved)
        #expect(repo.userCELRules() == [definition])
        #expect(db.savedCELRules == [definition])
        #expect(db.celRuleSaveCount == 1)
    }

    @Test("addCELRule rejects a definition that does not compile and saves nothing")
    func addRejectsDefinitionThatDoesNotCompile() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        let outcome = repo.addCELRule(makeCELRule(evaluation: "true"))

        #expect(outcome == .rejected(.evaluation(.wrongResultType(expected: .decision, found: .bool))))
        #expect(repo.userCELRules().isEmpty)
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("addCELRule rejects an invalid applies path")
    func addRejectsInvalidAppliesPath() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        let outcome = repo.addCELRule(makeCELRule(appliesPath: "etc/pam.d"))

        #expect(outcome == .rejected(.invalidPath(.notAbsolute)))
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("addCELRule rejects a session duration that is not finite or not above zero", arguments: [
        TimeInterval.infinity,
        -TimeInterval.infinity,
        TimeInterval.nan,
        0,
        -1,
    ])
    func addRejectsUnusableSessionDuration(duration: TimeInterval) {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        let outcome = repo.addCELRule(makeCELRule(authorizationSessionDuration: duration))

        #expect(outcome == .invalidAuthorizationSessionDuration)
        #expect(repo.userCELRules().isEmpty)
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("addCELRule rejects a duplicate ID")
    func addRejectsDuplicateID() {
        let existing = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.addCELRule(makeCELRule(id: existing.id, appliesPath: "/etc/other"))

        #expect(outcome == .duplicateID)
        #expect(repo.userCELRules() == [existing])
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("updateCELRule replaces the stored definition")
    func updateReplacesDefinition() {
        let existing = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([existing])
        let repo = PolicyRepository(database: db)
        let updated = makeCELRule(id: existing.id, appliesPath: "/etc/ssh")

        let outcome = repo.updateCELRule(updated)

        #expect(outcome == .saved)
        #expect(repo.userCELRules() == [updated])
        #expect(db.savedCELRules == [updated])
    }

    @Test("updateCELRule of an unknown ID gives ruleNotFound")
    func updateOfUnknownIDGivesRuleNotFound() {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        let outcome = repo.updateCELRule(makeCELRule())

        #expect(outcome == .ruleNotFound)
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("updateCELRule rejects a definition that does not compile and keeps the stored one")
    func updateRejectsDefinitionThatDoesNotCompile() {
        let existing = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.updateCELRule(makeCELRule(id: existing.id, appliesCondition: "DENY"))

        #expect(outcome == .rejected(.appliesCondition(.wrongResultType(expected: .bool, found: .decision))))
        #expect(repo.userCELRules() == [existing])
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("updateCELRule rejects a session duration that is not finite")
    func updateRejectsInfiniteSessionDuration() {
        let existing = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([existing])
        let repo = PolicyRepository(database: db)

        let outcome = repo.updateCELRule(makeCELRule(id: existing.id, authorizationSessionDuration: .infinity))

        #expect(outcome == .invalidAuthorizationSessionDuration)
        #expect(db.celRuleSaveCount == 0)
    }

    @Test("removeCELRule deletes by ID and saves")
    func removeDeletesByID() {
        let kept = makeCELRule()
        let removed = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([kept, removed])
        let repo = PolicyRepository(database: db)

        repo.removeCELRule(ruleID: removed.id)

        #expect(repo.userCELRules() == [kept])
        #expect(db.savedCELRules == [kept])
    }

    @Test("managedCELRules returns the managed CEL rules from init and resync")
    func managedCELRulesFromInitAndResync() {
        let fromInit = makeCELRule()
        let fromResync = makeCELRule()
        let repo = PolicyRepository(database: FakeDatabase(), managedCELRules: [fromInit])
        #expect(repo.managedCELRules() == [fromInit])

        repo.resync(
            managedFAARules: [],
            managedCELRules: [fromResync],
            managedAllowlist: [],
            managedQuietList: [],
            managedJailRules: [],
            xprotectEntries: [],
            managedDisabledBaselineSigningIDs: [],
            managedAuditLogSensitiveFields: nil,
            managedAuditLogAllowDecisions: nil,
            managedCELEngineManagement: .userSetting
        )

        #expect(repo.managedCELRules() == [fromResync])
    }

    @Test("encodedUserCELRules round trips through JSON")
    func encodedUserCELRulesRoundTrips() throws {
        let definition = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([definition])
        let repo = PolicyRepository(database: db)

        let decoded = try JSONDecoder().decode([CELRuleDefinition].self, from: repo.encodedUserCELRules() as Data)

        #expect(decoded == [definition])
    }

    @Test("encodedUserCELRules drops a rule that does not encode and keeps the rest")
    func encodedUserCELRulesDropsUnencodableRule() throws {
        let kept = makeCELRule()
        let unencodable = makeCELRule(authorizationSessionDuration: .infinity)
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([unencodable, kept])
        let repo = PolicyRepository(database: db)

        let decoded = try JSONDecoder().decode([CELRuleDefinition].self, from: repo.encodedUserCELRules() as Data)

        #expect(decoded == [kept])
    }

    @Test("the CEL rule list state drops a rule that does not encode and keeps the rest")
    func celRuleListStateDropsUnencodableRule() throws {
        let kept = makeCELRule()
        let unencodable = makeCELRule(authorizationSessionDuration: .infinity)
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([unencodable, kept])
        let repo = PolicyRepository(database: db, managedCELRules: [unencodable])

        let state = CELRuleListState.current(from: repo, enforcing: CELDecidingPolicy(repo.policySources()))

        #expect(try state.decodedUserRules() == [kept])
        #expect(try state.decodedManagedRules().isEmpty)
        #expect(state.readiness == .configured)
    }

    @Test("the CEL rule list state lists the compile failures of the deciding policy, FAARule failures included")
    func celRuleListStateListsDecidingPolicyCompileFailures() throws {
        let brokenCELRule = makeCELRule(appliesCondition: nil, evaluation: "DENY +")
        let tooLong = makeRuleWithTooLongCELSource()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([brokenCELRule])
        db.userRulesResult = .ok([tooLong])
        let repo = PolicyRepository(database: db)
        let decidingPolicy = CELDecidingPolicy(repo.policySources())

        let state = CELRuleListState.current(from: repo, enforcing: decidingPolicy)

        #expect(try state.decodedCompileFailures() == decidingPolicy.compileFailures)
        #expect(try state.decodedCompileFailures().map(\.ruleID) == [tooLong.id, brokenCELRule.id])
    }

    @Test("suspect user CEL rules enter the policy sources locked down")
    func suspectUserCELRulesAreLockedDown() {
        let suspect = makeCELRule(appliesPath: "/Users/alice/.ssh")
        let db = FakeDatabase()
        db.userCELRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        let sources = repo.policySources()

        #expect(sources.userRules == [suspect].map(\.lockedDown))
        #expect(sources.userRules.first?.evaluation == "DENY")
        #expect(sources.userRules.first?.appliesCondition == nil)
        #expect(sources.userRules.first?.appliesPath == "/Users/alice/.ssh")
        #expect(repo.userCELRules().isEmpty)
    }

    @Test("suspect CEL rules raise a signature issue and appear in the notification")
    func suspectCELRulesRaiseSignatureIssue() throws {
        let suspect = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        let notification = try #require(repo.pendingSignatureIssueNotification())

        #expect(repo.hasPendingSignatureIssue)
        let data = try #require(notification.suspectCELRulesData) as Data
        #expect(try JSONDecoder().decode([CELRuleDefinition].self, from: data) == [suspect])
    }

    @Test("approve of suspect CEL rules re-signs them and applies them")
    func approveOfSuspectCELRulesAppliesThem() {
        let suspect = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .suspect([suspect])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(repo.hasPendingSignatureIssue == false)
        #expect(db.savedResolutions.first?.userCELRules == .replace([suspect]))
        #expect(repo.userCELRules() == [suspect])
        #expect(repo.policySources().userRules == [suspect])
    }

    @Test("approve of suspect CEL rules leaves out a row whose session duration is not above zero")
    func approveLeavesOutRowWithZeroSessionDuration() {
        let valid = makeCELRule()
        let zeroDuration = makeCELRule(authorizationSessionDuration: 0)
        let db = FakeDatabase()
        db.userCELRulesResult = .suspect([valid, zeroDuration])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(db.savedResolutions.first?.userCELRules == .replace([valid]))
        #expect(db.savedCELRules == [valid])
        #expect(repo.userCELRules() == [valid])
        #expect(repo.policySources().userRules == [valid])
    }

    @Test("approve of suspect CEL rules that all fail the save check saves an empty table")
    func approveOfOnlyRejectedRowsSavesEmptyTable() {
        let db = FakeDatabase()
        db.userCELRulesResult = .suspect([
            makeCELRule(authorizationSessionDuration: -5),
            makeCELRule(evaluation: "true"),
        ])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(db.savedResolutions.first?.userCELRules == .replace([]))
        #expect(repo.userCELRules().isEmpty)
        #expect(repo.policySources().userRules.isEmpty)
        #expect(repo.hasPendingSignatureIssue == false)
    }

    @Test("reject of suspect CEL rules writes an empty table")
    func rejectOfSuspectCELRulesWritesEmptyTable() {
        let db = FakeDatabase()
        db.userCELRulesResult = .suspect([makeCELRule()])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(db.savedResolutions.first?.userCELRules == .replace([]))
        #expect(repo.policySources().userRules.isEmpty)
    }

    @Test("a resolution of another suspect table keeps the verified CEL rules")
    func resolutionOfAnotherTableKeepsVerifiedCELRules() {
        let verified = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([verified])
        db.userRulesResult = .suspect([makeRule()])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(db.savedResolutions.first?.userCELRules == .keep)
        #expect(repo.userCELRules() == [verified])
    }

    @Test("policy sources keep built-in, managed and user rules apart")
    func policySourcesKeepTiersApart() {
        let managedRule = makeRule(source: .mdm)
        let managedCELRule = makeCELRule()
        let userRule = makeRule()
        let userCELRule = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([userRule])
        db.userCELRulesResult = .ok([userCELRule])
        let repo = PolicyRepository(database: db, managedFAARules: [managedRule], managedCELRules: [managedCELRule])

        let sources = repo.policySources()

        #expect(sources.builtinRules == builtinCELRules)
        #expect(sources.managedRules == [FAARuleTranslator.definition(for: managedRule), managedCELRule])
        #expect(sources.userRules == [FAARuleTranslator.definition(for: userRule), userCELRule])
    }

    @Test("policy sources put locked-down suspect user rules before locked-down suspect CEL rules")
    func policySourcesOrderSuspectUserRules() {
        let suspectRule = makeRule(prefix: "/suspect")
        let suspectCELRule = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspectRule])
        db.userCELRulesResult = .suspect([suspectCELRule])
        let repo = PolicyRepository(database: db)

        #expect(repo.policySources().userRules == [FAARuleTranslator.definition(for: suspectRule.lockedDown), suspectCELRule.lockedDown])
    }

    @Test("legacy engine rules put faaPolicy before managed and unmigrated user FAARules")
    func legacyEngineRulesOrder() {
        let managedRule = makeRule(source: .mdm)
        let userRule = makeRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([userRule])
        let repo = PolicyRepository(database: db, managedFAARules: [managedRule])

        #expect(repo.legacyEngineRules() == faaPolicy + [managedRule, userRule])
    }

    @Test("legacy engine rules put faaPolicy before managed and locked-down suspect FAARules")
    func legacyEngineRulesOrderWithSuspectUserRules() {
        let managedRule = makeRule(source: .mdm)
        let suspectRule = makeRule(prefix: "/suspect")
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspectRule])
        let repo = PolicyRepository(database: db, managedFAARules: [managedRule])

        #expect(repo.legacyEngineRules() == faaPolicy + [managedRule, suspectRule.lockedDown])
    }

    @Test("addCELRule with a built-in ID returns reservedRuleID", arguments: builtinCELRules.map(\.id))
    func addCELRuleWithBuiltinIDIsReserved(builtinID: UUID) {
        let db = FakeDatabase()
        let repo = PolicyRepository(database: db)

        let result = repo.addCELRule(makeCELRule(id: builtinID))

        #expect(result == .reservedRuleID)
        #expect(db.celRuleSaveCount == 0)
        #expect(repo.userCELRules().isEmpty)
    }

    @Test("updateCELRule with a built-in ID returns reservedRuleID")
    func updateCELRuleWithBuiltinIDIsReserved() throws {
        let builtinID = try #require(builtinCELRules.first?.id)
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([makeCELRule(id: builtinID)])
        let repo = PolicyRepository(database: db)

        let result = repo.updateCELRule(makeCELRule(id: builtinID, appliesPath: "/etc/other"))

        #expect(result == .reservedRuleID)
        #expect(db.celRuleSaveCount == 0)
    }
}

// MARK: - User rule migration

private let migrationEditor = CELProcessFacts(path: "/Applications/Editor.app/Contents/MacOS/Editor", teamID: "EDITORTEAM", signingID: "com.example.editor")
private let migrationOtherProcess = CELProcessFacts(path: "/usr/local/bin/tool", teamID: "OTHERTEAM", signingID: "com.example.tool")

private func migrationRequest(path: String, access: CELAccessKind, process: CELProcessFacts) -> CELPolicyRequest {
    CELPolicyRequest(
        path: path,
        secondaryPath: nil,
        reach: .singlePath,
        access: access,
        operation: "open",
        process: process,
        responsible: nil,
        processAncestors: { [] },
        responsibleAncestors: { [] }
    )
}

@Suite("PolicyRepository user rule migration")
struct PolicyRepositoryUserRuleMigrationTests {
    @Test("verified user rules migrate in front of existing CEL rules")
    func verifiedUserRulesMigrateInFront() {
        let faaA = makeRule(prefix: "/a")
        let faaB = makeRule(prefix: "/b")
        let celC = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([faaA, faaB])
        db.userCELRulesResult = .ok([celC])
        let repo = PolicyRepository(database: db)

        let outcome = repo.migrateUserRulesToCEL()

        #expect(outcome == .migrated(count: 2))
        #expect(db.savedMigration?.map(\.id) == [faaA.id, faaB.id, celC.id])
        #expect(db.savedMigration == [FAARuleTranslator.definition(for: faaA), FAARuleTranslator.definition(for: faaB), celC])
        #expect(db.userRuleRows == [])
        #expect(repo.userCELRules() == [FAARuleTranslator.definition(for: faaA), FAARuleTranslator.definition(for: faaB), celC])
        #expect(repo.legacyEngineRules() == faaPolicy)
    }

    @Test("a rule in both tables keeps the CEL row")
    func ruleInBothTablesKeepsCELRow() throws {
        let shared = UUID()
        let celC = makeCELRule()
        let celShared = makeCELRule(id: shared, evaluation: "DENY")
        let db = FakeDatabase()
        db.userRulesResult = .ok([makeRule(id: shared, prefix: "/a")])
        db.userCELRulesResult = .ok([celC, celShared])
        let repo = PolicyRepository(database: db)

        _ = repo.migrateUserRulesToCEL()

        let savedMigration = try #require(db.savedMigration)
        #expect(savedMigration.map(\.id) == [shared, celC.id])
        #expect(savedMigration.first?.evaluation == "DENY")
        #expect(savedMigration.first == celShared)
    }

    @Test("suspect CEL table delays the migration")
    func suspectCELTableDelaysMigration() {
        let faaA = makeRule(prefix: "/a")
        let db = FakeDatabase()
        db.userRulesResult = .ok([faaA])
        db.userCELRulesResult = .suspect([makeCELRule()])
        let repo = PolicyRepository(database: db)

        let outcome = repo.migrateUserRulesToCEL()

        #expect(outcome == .waitingForSignatureResolution)
        #expect(db.savedMigration == nil)
        #expect(db.userRuleRows == [faaA])
        #expect(repo.policySources().userRules.map(\.id).first == faaA.id)
        #expect(repo.legacyEngineRules() == faaPolicy + [faaA])
    }

    @Test("suspect user rules table delays the migration")
    func suspectUserRulesTableDelaysMigration() {
        let suspect = makeRule(prefix: "/a")
        let db = FakeDatabase()
        db.userRulesResult = .suspect([suspect])
        db.userCELRulesResult = .ok([makeCELRule()])
        let repo = PolicyRepository(database: db)

        let outcome = repo.migrateUserRulesToCEL()

        #expect(outcome == .waitingForSignatureResolution)
        #expect(db.savedMigration == nil)
        #expect(db.userRuleRows == [suspect])
    }

    @Test("a migration that the database rolls back leaves the rules unmigrated")
    func rolledBackMigrationLeavesRulesUnmigrated() {
        let faaA = makeRule(prefix: "/a")
        let celC = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([faaA])
        db.userCELRulesResult = .ok([celC])
        db.userRuleMigrationOutcome = .rolledBack
        let repo = PolicyRepository(database: db)

        let outcome = repo.migrateUserRulesToCEL()

        #expect(outcome == .failed)
        #expect(repo.policySources().userRules.map(\.id) == [faaA.id, celC.id])
        #expect(repo.userCELRules() == [celC])
        #expect(repo.legacyEngineRules() == faaPolicy + [faaA])
        #expect(db.userRuleRows == [faaA])
    }

    @Test("approve after a delayed migration writes both sets")
    func approveAfterDelayedMigrationWritesBothSets() {
        let faaA = makeRule(prefix: "/a")
        let celC = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .ok([faaA])
        db.userCELRulesResult = .suspect([celC])
        let repo = PolicyRepository(database: db)
        _ = repo.migrateUserRulesToCEL()

        repo.resolveSignatureIssue(.approve)

        #expect(db.savedResolutions.count == 1)
        #expect(db.savedResolutions.first?.userCELRules == .replace([FAARuleTranslator.definition(for: faaA), celC]))
        #expect(db.savedResolutions.first?.userRules == .replace([]))
        #expect(repo.userCELRules() == [FAARuleTranslator.definition(for: faaA), celC])
        #expect(repo.legacyEngineRules() == faaPolicy)
        #expect(repo.migrateUserRulesToCEL() == .nothingToMigrate)
    }

    @Test("reject after a delayed migration writes the verified user rules only")
    func rejectAfterDelayedMigrationWritesVerifiedUserRules() {
        let faaA = makeRule(prefix: "/a")
        let db = FakeDatabase()
        db.userRulesResult = .ok([faaA])
        db.userCELRulesResult = .suspect([makeCELRule()])
        let repo = PolicyRepository(database: db)
        _ = repo.migrateUserRulesToCEL()

        repo.resolveSignatureIssue(.reject)

        #expect(db.savedResolutions.first?.userCELRules == .replace([FAARuleTranslator.definition(for: faaA)]))
        #expect(db.savedResolutions.first?.userRules == .replace([]))
    }

    @Test("suspect user rules migrate on approve, including a rule that does not compile")
    func suspectUserRulesMigrateOnApprove() {
        let valid = makeRule(prefix: "/valid")
        let tooLong = makeRuleWithTooLongCELSource()
        let celC = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([valid, tooLong])
        db.userCELRulesResult = .ok([celC])
        let repo = PolicyRepository(database: db)
        _ = repo.migrateUserRulesToCEL()

        repo.resolveSignatureIssue(.approve)

        let expected = [FAARuleTranslator.definition(for: valid), FAARuleTranslator.definition(for: tooLong), celC]
        #expect(db.savedResolutions.first?.userCELRules == .replace(expected))
        #expect(db.savedResolutions.first?.userRules == .replace([]))
        #expect(db.savedCELRules == expected)
        #expect(db.userRuleRows == [])
        #expect(repo.userCELRules() == expected)
    }

    @Test("suspect user rules are discarded on reject")
    func suspectUserRulesDiscardedOnReject() {
        let celC = makeCELRule()
        let db = FakeDatabase()
        db.userRulesResult = .suspect([makeRule(prefix: "/a")])
        db.userCELRulesResult = .ok([celC])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(db.savedResolutions.first?.userRules == .replace([]))
        #expect(db.savedResolutions.first?.userCELRules == .keep)
        #expect(db.userRuleRows == [])
        #expect(repo.userCELRules() == [celC])
        #expect(repo.policySources().userRules == [celC])
    }

    @Test("no stored user rules is nothing to migrate")
    func noStoredUserRulesIsNothingToMigrate() {
        let celC = makeCELRule()
        let db = FakeDatabase()
        db.userCELRulesResult = .ok([celC])
        let repo = PolicyRepository(database: db)

        let outcome = repo.migrateUserRulesToCEL()

        #expect(outcome == .nothingToMigrate)
        #expect(db.savedMigration == nil)
        #expect(repo.userCELRules() == [celC])
    }

    @Test("migration keeps decisions")
    func migrationKeepsDecisions() {
        let secret = FAARule(
            protectedPathPrefix: "/Users/alice/secret",
            allowedSignatures: [ProcessSignature(teamID: migrationEditor.teamID, signingID: migrationEditor.signingID)]
        )
        let writeOnly = FAARule(protectedPathPrefix: "/Users/alice/notes", enforceOnWriteOnly: true)
        let overlappingCELRule = makeCELRule(appliesPath: "/Users/alice/secret", appliesCondition: nil, evaluation: "DENY")
        let db = FakeDatabase()
        db.userRulesResult = .ok([secret, writeOnly])
        db.userCELRulesResult = .ok([overlappingCELRule])
        let repo = PolicyRepository(database: db)
        let requests = [
            migrationRequest(path: "/Users/alice/secret/key", access: .read, process: migrationEditor),
            migrationRequest(path: "/Users/alice/secret/key", access: .read, process: migrationOtherProcess),
            migrationRequest(path: "/Users/alice/notes/today", access: .read, process: migrationOtherProcess),
            migrationRequest(path: "/Users/alice/notes/today", access: .write, process: migrationOtherProcess),
            migrationRequest(path: "/Users/alice/other", access: .write, process: migrationOtherProcess),
        ]
        let before = CELDecidingPolicy(repo.policySources())
        let decisionsBefore = requests.map { before.policy.decide($0) }

        #expect(repo.migrateUserRulesToCEL() == .migrated(count: 2))

        let after = CELDecidingPolicy(repo.policySources())
        #expect(requests.map { after.policy.decide($0) } == decisionsBefore)
        #expect(after.compileFailures == before.compileFailures)
    }
}
