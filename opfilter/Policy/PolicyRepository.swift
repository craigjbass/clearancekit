//
//  PolicyRepository.swift
//  opfilter
//
//  Owns policy and allowlist state, persistence, and signature-issue handling.
//  XPCServer wires this to the filter and to EventBroadcaster.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "policy-repository")

// MARK: - DatabaseLoadResult

enum DatabaseLoadResult<T> {
    case ok([T])
    case suspect([T])
}

// MARK: - PolicyDatabaseProtocol

protocol UserRuleStore: AnyObject {
    func loadUserRulesResult() -> DatabaseLoadResult<FAARule>
}

/// The migration empties `user_rules` and writes `user_cel_rules` in one
/// transaction, and signs both tables. A rolled back transaction changes
/// neither table.
protocol UserRuleMigrationStore: AnyObject {
    func saveUserRuleMigration(_ celRules: [CELRuleDefinition]) -> TransactionOutcome
}

/// The preset copy upgrade replaces `user_cel_rules` in one signed
/// transaction. A rolled back transaction leaves the table unchanged.
protocol PresetCopyUpgradeStore: AnyObject {
    func savePresetCopyUpgrade(_ celRules: [CELRuleDefinition]) -> TransactionOutcome
}

protocol UserAllowlistStore: AnyObject {
    func loadUserAllowlistResult() -> DatabaseLoadResult<AllowlistEntry>
    func saveUserAllowlist(_ entries: [AllowlistEntry])
}

/// Resolving a signature issue replaces every suspect table in one transaction.
protocol SignatureIssueResolutionStore: AnyObject {
    func saveSignatureIssueResolution(_ resolution: SignatureIssueResolution) -> TransactionOutcome
}

protocol UserAncestorAllowlistStore: AnyObject {
    func loadUserAncestorAllowlistResult() -> DatabaseLoadResult<AncestorAllowlistEntry>
    func saveUserAncestorAllowlist(_ entries: [AncestorAllowlistEntry])
}

protocol UserQuietListStore: AnyObject {
    func loadUserQuietListResult() -> DatabaseLoadResult<QuietListEntry>
    func saveUserQuietList(_ entries: [QuietListEntry])
}

protocol UserJailRuleStore: AnyObject {
    func loadUserJailRulesResult() -> DatabaseLoadResult<JailRule>
    func saveUserJailRules(_ rules: [JailRule])
}

protocol UserCELRuleStore: AnyObject {
    func loadUserCELRulesResult() -> DatabaseLoadResult<CELRuleDefinition>
    func saveUserCELRules(_ rules: [CELRuleDefinition])
}

protocol FeatureFlagStore: AnyObject {
    func loadFeatureFlagsResult() -> DatabaseLoadResult<FeatureFlag>
    func saveFeatureFlags(_ flags: [FeatureFlag])
}

protocol BundleUpdaterSignatureStore: AnyObject {
    func loadBundleUpdaterSignaturesResult() -> DatabaseLoadResult<BundleUpdaterSignature>
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature])
}

protocol UserDisabledBaselineAllowlistStore: AnyObject {
    func loadUserDisabledBaselineSigningIDsResult() -> DatabaseLoadResult<String>
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: [String])
}

/// Each signed table is its own store. PolicyRepository owns every table,
/// so it takes one object that provides all of them.
typealias PolicyDatabaseProtocol = UserRuleStore
    & UserRuleMigrationStore
    & PresetCopyUpgradeStore
    & UserAllowlistStore
    & SignatureIssueResolutionStore
    & UserAncestorAllowlistStore
    & UserQuietListStore
    & UserJailRuleStore
    & UserCELRuleStore
    & FeatureFlagStore
    & BundleUpdaterSignatureStore
    & UserDisabledBaselineAllowlistStore

// MARK: - PolicyRepository

// A missing feature flag gives the protective value of that flag.
private enum MissingFeatureFlagValue {
    case off
    case on

    var isEnabled: Bool {
        switch self {
        case .off: false
        case .on: true
        }
    }
}

private extension PolicyRepository.State {
    var managedRules: [CELRuleDefinition] {
        managedFAARules.map(FAARuleTranslator.definition(for:)) + managedCELRules
    }

    var hasPendingSignatureIssue: Bool {
        pendingSuspectUserRules != nil
            || pendingSuspectUserAllowlist != nil
            || pendingSuspectUserAncestorAllowlist != nil
            || pendingSuspectUserQuietList != nil
            || pendingSuspectUserJailRules != nil
            || pendingSuspectUserCELRules != nil
            || pendingSuspectBundleUpdaterSignatures != nil
            || pendingSuspectUserDisabledBaselineSigningIDs != nil
            || pendingSuspectFeatureFlags != nil
    }

    var mcpEnabled: Bool {
        isFeatureFlagEnabled(FeatureFlagID.mcpServerEnabled, whenMissing: .off)
    }

    var bundleProtectionEnabled: Bool {
        isFeatureFlagEnabled(FeatureFlagID.bundleProtectionEnabled, whenMissing: .on)
    }

    var advancedModeEnabled: Bool {
        isFeatureFlagEnabled(FeatureFlagID.advancedModeEnabled, whenMissing: .off)
    }

    var userAuditLogSensitiveFields: AuditLogSensitiveFields {
        isFeatureFlagEnabled(FeatureFlagID.auditLogSensitiveFieldsPublic, whenMissing: .off) ? .visible : .redacted
    }

    var userAuditLogAllowDecisions: AuditLogAllowDecisions {
        isFeatureFlagEnabled(FeatureFlagID.auditLogAllowDecisionsLogged, whenMissing: .off) ? .logged : .omitted
    }

    var mcpQuietListToolsAccess: MCPQuietListToolsAccess {
        isFeatureFlagEnabled(FeatureFlagID.mcpQuietListToolsEnabled, whenMissing: .off) ? .enabled : .disabled
    }

    private func isFeatureFlagEnabled(_ id: UUID, whenMissing missingValue: MissingFeatureFlagValue) -> Bool {
        guard let flag = featureFlags.first(where: { $0.id == id }) else { return missingValue.isEnabled }
        return flag.enabled
    }

    /// AR-19: a table that protects as well as allows stays in force with no
    /// allow criteria while it is suspect. Suspect user rules get the same
    /// treatment in `policySources`, from the pending rules.
    mutating func applyFailClosedValuesForSuspectTables() {
        if let rules = pendingSuspectUserJailRules {
            userJailRules = rules.map(\.lockedDown)
            logger.fault("PolicyRepository: Keeping \(rules.count) suspect jail rule(s) applied with no allowed paths")
        }
        if pendingSuspectUserDisabledBaselineSigningIDs != nil {
            userDisabledBaselineSigningIDs = Set(baselineAllowlist.map(\.signingID))
            logger.fault("PolicyRepository: Disabling every baseline allowlist entry while the user disabled baseline list is suspect")
        }
        if pendingSuspectFeatureFlags != nil {
            // Disable MCP (safe default), keep bundle protection ON (the
            // kill-switch defaults to maximum protection) and turn advanced
            // mode OFF (matches first-launch default). The audit log flags
            // are left out, so the audit log redacts the
            // sensitive fields and writes denied accesses only. The MCP quiet
            // list tools flag is left out, so the quiet list tools stay
            // disabled.
            featureFlags = [
                FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: PolicyRepository.mcpServerFlagName, enabled: false),
                FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: PolicyRepository.bundleProtectionFlagName, enabled: true),
                FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: PolicyRepository.advancedModeFlagName, enabled: false),
            ]
            logger.warning("PolicyRepository: Using the protective feature flags while the feature flag table is suspect")
        }
    }

    var disabledBaselineAllowlist: DisabledBaselineAllowlist {
        DisabledBaselineAllowlist(
            managedSigningIDs: managedDisabledBaselineSigningIDs,
            userSigningIDs: userDisabledBaselineSigningIDs
        )
    }
}

enum UserEntryAddOutcome: Equatable {
    case added
    case duplicateID
}

enum UserRuleMigrationOutcome: Equatable {
    case nothingToMigrate
    case migrated(count: Int)
    case waitingForSignatureResolution
    case failed
}

enum PresetCopyUpgradeOutcome: Equatable {
    case nothingToUpgrade
    case upgraded(count: Int)
    case waitingForSignatureResolution
    case failed
}

/// The result of `PolicyRepository.resolveSignatureIssue(_:)`.
enum SignatureIssueResolutionOutcome: Equatable {
    case resolved
    /// The database rolled back the write. Nothing changed.
    case failed
}

enum CELRuleSaveResult: Equatable {
    case saved
    case duplicateID
    case ruleNotFound
    case rejected(CELRuleCompileError)
    case invalidAuthorizationSessionDuration
    case reservedRuleID
    case emptyTitle
}

final class PolicyRepository: @unchecked Sendable {
    fileprivate struct State {
        // The FAAPolicy rules as parsed. A resync that cannot read the
        // profile keeps them, and the policy sources translate them to CEL.
        var managedFAARules: [FAARule] = []
        // The verified `user_rules` rows that have not moved to
        // `user_cel_rules` yet, translated to CEL.
        var unmigratedUserRules: [CELRuleDefinition] = []
        var managedCELRules: [CELRuleDefinition] = []
        var userCELRules: [CELRuleDefinition] = []
        var xprotectEntries: [AllowlistEntry] = []
        var managedAllowlist: [AllowlistEntry] = []
        var managedDisabledBaselineSigningIDs: Set<String> = []
        var userDisabledBaselineSigningIDs: Set<String> = []
        var userAllowlist: [AllowlistEntry] = []
        var managedAncestorAllowlist: [AncestorAllowlistEntry] = []
        var userAncestorAllowlist: [AncestorAllowlistEntry] = []
        var managedQuietList: [QuietListEntry] = []
        var userQuietList: [QuietListEntry] = []
        var managedJailRules: [JailRule] = []
        var userJailRules: [JailRule] = []
        var pendingSuspectUserRules: [FAARule]?
        var pendingSuspectUserAllowlist: [AllowlistEntry]?
        var pendingSuspectUserAncestorAllowlist: [AncestorAllowlistEntry]?
        var pendingSuspectUserQuietList: [QuietListEntry]?
        var pendingSuspectUserJailRules: [JailRule]?
        var pendingSuspectUserCELRules: [CELRuleDefinition]?
        var pendingSuspectBundleUpdaterSignatures: [BundleUpdaterSignature]?
        var pendingSuspectUserDisabledBaselineSigningIDs: [String]?
        var pendingSuspectFeatureFlags: [FeatureFlag]?
        var featureFlags: [FeatureFlag] = []
        var managedAuditLogSensitiveFields: AuditLogSensitiveFields?
        var managedAuditLogAllowDecisions: AuditLogAllowDecisions?
        var bundleUpdaterSignatures: [BundleUpdaterSignature] = []
    }

    private let storage: OSAllocatedUnfairLock<State>
    private let database: PolicyDatabaseProtocol
    /// Each mutation holds this lock from its state change until its save
    /// returns, so the saves reach the database in the order of the state
    /// changes. It is a separate NSLock because a save does SQLite and
    /// keychain I/O, and `storage` must not be held across blocking work.
    private let persistenceLock = NSLock()
    private let previousPresetRules: [UUID: [CELRuleDefinition]]
    private let currentPresetRules: [UUID: CELRuleDefinition]

    init(
        database: PolicyDatabaseProtocol,
        previousPresetRules: [UUID: [CELRuleDefinition]] = [:],
        currentPresetRules: [UUID: CELRuleDefinition] = [:],
        managedFAARules: [FAARule] = [],
        managedCELRules: [CELRuleDefinition] = [],
        managedAllowlist: [AllowlistEntry] = [],
        managedQuietList: [QuietListEntry] = [],
        managedJailRules: [JailRule] = [],
        xprotectEntries: [AllowlistEntry] = [],
        managedDisabledBaselineSigningIDs: Set<String> = [],
        managedAuditLogSensitiveFields: AuditLogSensitiveFields? = nil,
        managedAuditLogAllowDecisions: AuditLogAllowDecisions? = nil
    ) {
        var initialState = State()
        initialState.managedFAARules = managedFAARules
        initialState.managedCELRules = managedCELRules
        initialState.managedAllowlist = managedAllowlist
        initialState.managedQuietList = managedQuietList
        initialState.managedJailRules = managedJailRules
        initialState.xprotectEntries = xprotectEntries
        initialState.managedDisabledBaselineSigningIDs = managedDisabledBaselineSigningIDs
        initialState.managedAuditLogSensitiveFields = managedAuditLogSensitiveFields
        initialState.managedAuditLogAllowDecisions = managedAuditLogAllowDecisions

        // A suspect table stays out of the filter until the GUI resolves the
        // signature issue. Ancestor allowlist entries bypass all policy rules,
        // so they never become active without that approval.
        Self.loadSignedTable(database.loadUserRulesResult(), table: "user_rules", active: \.unmigratedUserRules, activeValue: { $0.map(FAARuleTranslator.definition(for:)) }, suspect: \.pendingSuspectUserRules, into: &initialState)
        Self.loadSignedTable(database.loadUserAllowlistResult(), table: "user_allowlist", active: \.userAllowlist, activeValue: { $0 }, suspect: \.pendingSuspectUserAllowlist, into: &initialState)
        Self.loadSignedTable(database.loadUserAncestorAllowlistResult(), table: "user_ancestor_allowlist", active: \.userAncestorAllowlist, activeValue: { $0 }, suspect: \.pendingSuspectUserAncestorAllowlist, into: &initialState)
        Self.loadSignedTable(database.loadUserQuietListResult(), table: "user_quiet_list", active: \.userQuietList, activeValue: { $0 }, suspect: \.pendingSuspectUserQuietList, into: &initialState)
        Self.loadSignedTable(database.loadUserJailRulesResult(), table: "user_jail_rules", active: \.userJailRules, activeValue: { $0 }, suspect: \.pendingSuspectUserJailRules, into: &initialState)
        Self.loadSignedTable(database.loadUserCELRulesResult(), table: "user_cel_rules", active: \.userCELRules, activeValue: { $0 }, suspect: \.pendingSuspectUserCELRules, into: &initialState)
        Self.loadSignedTable(database.loadFeatureFlagsResult(), table: "feature_flags", active: \.featureFlags, activeValue: { $0 }, suspect: \.pendingSuspectFeatureFlags, into: &initialState)
        Self.loadSignedTable(database.loadUserDisabledBaselineSigningIDsResult(), table: "user_disabled_baseline_allowlist", active: \.userDisabledBaselineSigningIDs, activeValue: { Set($0) }, suspect: \.pendingSuspectUserDisabledBaselineSigningIDs, into: &initialState)
        Self.loadSignedTable(database.loadBundleUpdaterSignaturesResult(), table: "bundle_updater_signatures", active: \.bundleUpdaterSignatures, activeValue: { $0 }, suspect: \.pendingSuspectBundleUpdaterSignatures, into: &initialState)
        initialState.applyFailClosedValuesForSuspectTables()

        self.storage = OSAllocatedUnfairLock(initialState: initialState)
        self.database = database
        self.previousPresetRules = previousPresetRules
        self.currentPresetRules = currentPresetRules
    }

    private static func loadSignedTable<Row, ActiveValue>(
        _ result: DatabaseLoadResult<Row>,
        table: String,
        active: WritableKeyPath<State, ActiveValue>,
        activeValue: ([Row]) -> ActiveValue,
        suspect: WritableKeyPath<State, [Row]?>,
        into state: inout State
    ) {
        switch result {
        case .ok(let rows):
            state[keyPath: active] = activeValue(rows)
        case .suspect(let rows):
            state[keyPath: suspect] = rows
            logger.warning("PolicyRepository: Signature issue for \(table, privacy: .public) — \(rows.count, privacy: .public) suspect row(s), awaiting GUI resolution")
        }
    }

    // MARK: - Resync

    func resync(
        managedFAARules: [FAARule],
        managedCELRules: [CELRuleDefinition],
        managedAllowlist: [AllowlistEntry],
        managedQuietList: [QuietListEntry],
        managedJailRules: [JailRule],
        xprotectEntries: [AllowlistEntry],
        managedDisabledBaselineSigningIDs: Set<String>,
        managedAuditLogSensitiveFields: AuditLogSensitiveFields?,
        managedAuditLogAllowDecisions: AuditLogAllowDecisions?
    ) {
        storage.withLock {
            $0.managedFAARules = managedFAARules
            $0.managedCELRules = managedCELRules
            $0.managedAllowlist = managedAllowlist
            $0.managedQuietList = managedQuietList
            $0.managedJailRules = managedJailRules
            $0.xprotectEntries = xprotectEntries
            $0.managedDisabledBaselineSigningIDs = managedDisabledBaselineSigningIDs
            $0.managedAuditLogSensitiveFields = managedAuditLogSensitiveFields
            $0.managedAuditLogAllowDecisions = managedAuditLogAllowDecisions
        }
    }

    @discardableResult
    func updateXProtectEntries(_ entries: [AllowlistEntry]) -> Bool {
        storage.withLock { state in
            let currentPaths = Set(state.xprotectEntries.map(\.processPath))
            let newPaths = Set(entries.map(\.processPath))
            guard currentPaths != newPaths else { return false }
            state.xprotectEntries = entries
            return true
        }
    }

    // MARK: - Merged views

    /// The managed rules keep the order that the FAARule engine used: the
    /// `FAAPolicy` rules come before the `CELRules` rules. The user rules that
    /// have not migrated come before the user CEL rules for the same reason.
    func policySources() -> CELPolicySources {
        storage.withLock { state in
            CELPolicySources(
                builtinRules: builtinCELRules,
                managedRules: state.managedRules,
                userRules: state.unmigratedUserRules
                    + (state.pendingSuspectUserRules ?? []).map { FAARuleTranslator.definition(for: $0.lockedDown) }
                    + state.userCELRules
                    + (state.pendingSuspectUserCELRules ?? []).map(\.lockedDown)
            )
        }
    }

    /// True when the `FAAPolicy` managed preference key holds at least one rule.
    var usesDeprecatedFAAPolicyKey: Bool {
        storage.withLock { !$0.managedFAARules.isEmpty }
    }

    func mergedAllowlist() -> [AllowlistEntry] {
        storage.withLock { state in
            enabledBaselineAllowlist(disabledSigningIDs: state.disabledBaselineAllowlist.allSigningIDs)
                + state.xprotectEntries + state.managedAllowlist + state.userAllowlist
        }
    }

    func mergedQuietList() -> [QuietListEntry] {
        storage.withLock { baselineQuietList + $0.managedQuietList + $0.userQuietList }
    }

    func disabledBaselineAllowlist() -> DisabledBaselineAllowlist {
        storage.withLock { $0.disabledBaselineAllowlist }
    }

    func setUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        storage.withLock { $0.userDisabledBaselineSigningIDs = signingIDs }
        database.saveUserDisabledBaselineSigningIDs(signingIDs.sorted())
    }

    func managedDisabledBaselineSigningIDs() -> Set<String> {
        storage.withLock { $0.managedDisabledBaselineSigningIDs }
    }

    func managedQuietList() -> [QuietListEntry] {
        storage.withLock { $0.managedQuietList }
    }

    func managedFAARules() -> [FAARule] {
        storage.withLock { $0.managedFAARules }
    }

    func managedAllowlist() -> [AllowlistEntry] {
        storage.withLock { $0.managedAllowlist }
    }

    func managedJailRules() -> [JailRule] {
        storage.withLock { $0.managedJailRules }
    }

    func mergedAncestorAllowlist() -> [AncestorAllowlistEntry] {
        storage.withLock { $0.managedAncestorAllowlist + $0.userAncestorAllowlist }
    }

    func mergedJailRules() -> [JailRule] {
        storage.withLock { $0.managedJailRules + $0.userJailRules }
    }

    // MARK: - User rule migration

    /// Moves the verified `user_rules` rows to `user_cel_rules`, in front of
    /// the CEL rows. The first rule wins a tie in the CEL policy, so this
    /// order keeps every decision. The migration waits while a user rule
    /// table is suspect, so it never signs rows that the user has not reviewed.
    /// The state changes only after the database commits, so a failed write
    /// leaves the rows unmigrated and enforced as before.
    func migrateUserRulesToCEL() -> UserRuleMigrationOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let step = storage.withLock { state -> UserRuleMigrationStep in
            guard state.pendingSuspectUserRules == nil else { return .finished(.waitingForSignatureResolution) }
            guard !state.unmigratedUserRules.isEmpty else { return .finished(.nothingToMigrate) }
            guard state.pendingSuspectUserCELRules == nil else { return .finished(.waitingForSignatureResolution) }
            return .save(UserRuleMigration(migrating: state.unmigratedUserRules, into: state.userCELRules))
        }
        switch step {
        case .finished(let outcome):
            return outcome
        case .save(let migration):
            return save(migration)
        }
    }

    private func save(_ migration: UserRuleMigration) -> UserRuleMigrationOutcome {
        switch database.saveUserRuleMigration(migration.userCELRules) {
        case .rolledBack:
            logger.error("PolicyRepository: The user rule migration rolled back — the user rules stay in user_rules")
            return .failed
        case .committed:
            storage.withLock { state in
                state.userCELRules = migration.userCELRules
                state.unmigratedUserRules = []
            }
            return .migrated(count: migration.migratedCount)
        }
    }

    // MARK: - Preset copy upgrade

    /// Replaces each stored preset copy that equals the definition of the
    /// previous release with the definition of this release, in the same
    /// position. A copy that the user changed stays as it is. The upgrade
    /// waits while a user rule table is suspect, so it never signs rows that
    /// the user has not reviewed. The state changes only after the database
    /// commits.
    func upgradePresetCopies() -> PresetCopyUpgradeOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let step = storage.withLock { state -> PresetCopyUpgradeStep in
            guard state.pendingSuspectUserRules == nil, state.pendingSuspectUserCELRules == nil else {
                return .finished(.waitingForSignatureResolution)
            }
            let upgrade = PresetCopyUpgrade(
                upgrading: state.userCELRules,
                previous: previousPresetRules,
                current: currentPresetRules
            )
            guard upgrade.upgradedCount > 0 else { return .finished(.nothingToUpgrade) }
            return .save(upgrade)
        }
        switch step {
        case .finished(let outcome):
            return outcome
        case .save(let upgrade):
            return save(upgrade)
        }
    }

    private func save(_ upgrade: PresetCopyUpgrade) -> PresetCopyUpgradeOutcome {
        switch database.savePresetCopyUpgrade(upgrade.userCELRules) {
        case .rolledBack:
            logger.error("PolicyRepository: The preset copy upgrade rolled back — the stored preset copies stay as they were")
            return .failed
        case .committed:
            storage.withLock { $0.userCELRules = upgrade.userCELRules }
            return .upgraded(count: upgrade.upgradedCount)
        }
    }

    // MARK: - CEL rule mutations

    func userCELRules() -> [CELRuleDefinition] {
        storage.withLock { $0.userCELRules }
    }

    func managedCELRules() -> [CELRuleDefinition] {
        storage.withLock { $0.managedCELRules }
    }

    /// The `FAAPolicy` rules as CEL definitions, then the `CELRules` rules.
    func managedRules() -> [CELRuleDefinition] {
        storage.withLock { $0.managedRules }
    }

    func addCELRule(_ definition: CELRuleDefinition) -> CELRuleSaveResult {
        if let rejection = Self.rejection(of: definition) { return rejection }
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [CELRuleDefinition]? = storage.withLock { state in
            guard !state.userCELRules.contains(where: { $0.id == definition.id }) else { return nil }
            state.userCELRules.append(definition)
            return state.userCELRules
        }
        guard let rules else {
            logger.error("PolicyRepository: addCELRule — id \(definition.id.uuidString, privacy: .public) already exists")
            return .duplicateID
        }
        database.saveUserCELRules(rules)
        return .saved
    }

    @discardableResult
    func updateCELRule(_ definition: CELRuleDefinition) -> CELRuleSaveResult {
        if let rejection = Self.rejection(of: definition) { return rejection }
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [CELRuleDefinition]? = storage.withLock { state in
            guard let index = state.userCELRules.firstIndex(where: { $0.id == definition.id }) else { return nil }
            state.userCELRules[index] = definition
            return state.userCELRules
        }
        guard let rules else {
            logger.error("PolicyRepository: updateCELRule — rule \(definition.id.uuidString, privacy: .public) not found")
            return .ruleNotFound
        }
        database.saveUserCELRules(rules)
        return .saved
    }

    func removeCELRule(ruleID: UUID) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules = storage.withLock { state -> [CELRuleDefinition] in
            state.userCELRules.removeAll { $0.id == ruleID }
            return state.userCELRules
        }
        database.saveUserCELRules(rules)
    }

    /// The database encodes the session duration as JSON, which has no
    /// value for infinity or NaN, so such a definition must never reach a save.
    private static func rejection(of definition: CELRuleDefinition) -> CELRuleSaveResult? {
        guard !builtinCELRules.contains(where: { $0.id == definition.id }) else {
            logger.error("PolicyRepository: CEL rule \(definition.id.uuidString, privacy: .public) uses the ID of a built-in rule")
            return .reservedRuleID
        }
        guard !definition.hasBlankTitle else {
            logger.error("PolicyRepository: CEL rule \(definition.id.uuidString, privacy: .public) has an empty title")
            return .emptyTitle
        }
        let duration = definition.authorizationSessionDuration
        guard duration.isFinite && duration > 0 else {
            logger.error("PolicyRepository: CEL rule \(definition.id.uuidString, privacy: .public) has a session duration that is not finite or not above zero")
            return .invalidAuthorizationSessionDuration
        }
        guard case .failure(let error) = CELRuleDefinitionCompiler.compile(definition, source: .user) else { return nil }
        logger.error("PolicyRepository: CEL rule \(definition.id.uuidString, privacy: .public) does not compile: \(String(describing: error), privacy: .public)")
        return .rejected(error)
    }

    // MARK: - Allowlist mutations

    func addAllowlistEntry(_ entry: AllowlistEntry) -> UserEntryAddOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let entries: [AllowlistEntry]? = storage.withLock { state in
            guard !state.userAllowlist.contains(where: { $0.id == entry.id }) else { return nil }
            state.userAllowlist.append(entry)
            return state.userAllowlist
        }
        guard let entries else {
            logger.error("PolicyRepository: addAllowlistEntry — id \(entry.id.uuidString, privacy: .public) already exists")
            return .duplicateID
        }
        database.saveUserAllowlist(entries)
        return .added
    }

    func removeAllowlistEntry(entryID: UUID) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let entries = storage.withLock { state -> [AllowlistEntry] in
            state.userAllowlist.removeAll { $0.id == entryID }
            return state.userAllowlist
        }
        database.saveUserAllowlist(entries)
    }

    // MARK: - Ancestor allowlist mutations

    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) -> UserEntryAddOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let entries: [AncestorAllowlistEntry]? = storage.withLock { state in
            guard !state.userAncestorAllowlist.contains(where: { $0.id == entry.id }) else { return nil }
            state.userAncestorAllowlist.append(entry)
            return state.userAncestorAllowlist
        }
        guard let entries else {
            logger.error("PolicyRepository: addAncestorAllowlistEntry — id \(entry.id.uuidString, privacy: .public) already exists")
            return .duplicateID
        }
        database.saveUserAncestorAllowlist(entries)
        return .added
    }

    func removeAncestorAllowlistEntry(entryID: UUID) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let entries = storage.withLock { state -> [AncestorAllowlistEntry] in
            state.userAncestorAllowlist.removeAll { $0.id == entryID }
            return state.userAncestorAllowlist
        }
        database.saveUserAncestorAllowlist(entries)
    }

    // MARK: - Quiet list mutations

    func addQuietListEntry(_ entry: QuietListEntry) -> UserEntryAddOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let entries: [QuietListEntry]? = storage.withLock { state in
            guard !state.userQuietList.contains(where: { $0.id == entry.id }) else { return nil }
            state.userQuietList.append(entry)
            return state.userQuietList
        }
        guard let entries else {
            logger.error("PolicyRepository: addQuietListEntry — id \(entry.id.uuidString, privacy: .public) already exists")
            return .duplicateID
        }
        database.saveUserQuietList(entries)
        return .added
    }

    func removeQuietListEntry(entryID: UUID) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let entries = storage.withLock { state -> [QuietListEntry] in
            state.userQuietList.removeAll { $0.id == entryID }
            return state.userQuietList
        }
        database.saveUserQuietList(entries)
    }

    // MARK: - Jail rule mutations

    func addJailRule(_ rule: JailRule) -> UserEntryAddOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [JailRule]? = storage.withLock { state in
            guard !state.userJailRules.contains(where: { $0.id == rule.id }) else { return nil }
            state.userJailRules.append(rule)
            return state.userJailRules
        }
        guard let rules else {
            logger.error("PolicyRepository: addJailRule — id \(rule.id.uuidString, privacy: .public) already exists")
            return .duplicateID
        }
        database.saveUserJailRules(rules)
        return .added
    }

    func updateJailRule(_ rule: JailRule) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [JailRule]? = storage.withLock { state in
            guard let index = state.userJailRules.firstIndex(where: { $0.id == rule.id }) else { return nil }
            state.userJailRules[index] = rule
            return state.userJailRules
        }
        guard let rules else {
            logger.error("PolicyRepository: updateJailRule — rule \(rule.id.uuidString, privacy: .public) not found")
            return
        }
        database.saveUserJailRules(rules)
    }

    func removeJailRule(ruleID: UUID) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules = storage.withLock { state -> [JailRule] in
            state.userJailRules.removeAll { $0.id == ruleID }
            return state.userJailRules
        }
        database.saveUserJailRules(rules)
    }

    // MARK: - Feature flags

    var mcpEnabled: Bool {
        storage.withLock { $0.mcpEnabled }
    }

    func setMCPEnabled(_ enabled: Bool) {
        let flag = FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: Self.mcpServerFlagName, enabled: enabled)
        saveFeatureFlag(flag)
    }

    var bundleProtectionEnabled: Bool {
        storage.withLock { $0.bundleProtectionEnabled }
    }

    func setBundleProtectionEnabled(_ enabled: Bool) {
        let flag = FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: Self.bundleProtectionFlagName, enabled: enabled)
        saveFeatureFlag(flag)
    }

    var advancedModeEnabled: Bool {
        storage.withLock { $0.advancedModeEnabled }
    }

    func setAdvancedModeEnabled(_ enabled: Bool) {
        let flag = FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: Self.advancedModeFlagName, enabled: enabled)
        saveFeatureFlag(flag)
    }

    fileprivate static let mcpServerFlagName = "mcp_server_enabled"
    fileprivate static let bundleProtectionFlagName = "bundle_protection_enabled"
    fileprivate static let advancedModeFlagName = "advanced_mode_enabled"

    private func saveFeatureFlag(_ flag: FeatureFlag) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.featureFlags.replaceOrAppend(flag)
            return state.featureFlags
        }
        database.saveFeatureFlags(flags)
    }

    // MARK: - Audit log privacy

    func auditLogPrivacySetting() -> AuditLogPrivacySetting {
        storage.withLock {
            AuditLogPrivacySetting(
                managedSensitiveFields: $0.managedAuditLogSensitiveFields,
                userSensitiveFields: $0.userAuditLogSensitiveFields
            )
        }
    }

    func setUserAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) {
        let flag = FeatureFlag(
            id: FeatureFlagID.auditLogSensitiveFieldsPublic,
            name: Self.auditLogSensitiveFieldsFlagName,
            enabled: sensitiveFields == .visible
        )
        saveFeatureFlag(flag)
    }

    func encodedAuditLogPrivacySetting() -> NSData {
        guard let data = try? JSONEncoder().encode(auditLogPrivacySetting()) else {
            fatalError("PolicyRepository: Failed to encode audit log privacy setting — this is a bug")
        }
        return data as NSData
    }

    private static let auditLogSensitiveFieldsFlagName = "audit_log_sensitive_fields_public"

    // MARK: - Audit log allow decisions

    func auditLogAllowDecisionsSetting() -> AuditLogAllowDecisionsSetting {
        storage.withLock {
            AuditLogAllowDecisionsSetting(
                managedAllowDecisions: $0.managedAuditLogAllowDecisions,
                userAllowDecisions: $0.userAuditLogAllowDecisions
            )
        }
    }

    func setUserAuditLogAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) {
        let flag = FeatureFlag(
            id: FeatureFlagID.auditLogAllowDecisionsLogged,
            name: Self.auditLogAllowDecisionsFlagName,
            enabled: allowDecisions == .logged
        )
        saveFeatureFlag(flag)
    }

    func encodedAuditLogAllowDecisionsSetting() -> NSData {
        guard let data = try? JSONEncoder().encode(auditLogAllowDecisionsSetting()) else {
            fatalError("PolicyRepository: Failed to encode audit log allow decisions setting — this is a bug")
        }
        return data as NSData
    }

    private static let auditLogAllowDecisionsFlagName = "audit_log_allow_decisions_logged"

    // MARK: - MCP quiet list tools

    var mcpQuietListToolsAccess: MCPQuietListToolsAccess {
        storage.withLock { $0.mcpQuietListToolsAccess }
    }

    func setMCPQuietListToolsAccess(_ access: MCPQuietListToolsAccess) {
        let flag = FeatureFlag(
            id: FeatureFlagID.mcpQuietListToolsEnabled,
            name: Self.mcpQuietListToolsFlagName,
            enabled: access == .enabled
        )
        saveFeatureFlag(flag)
    }

    func encodedMCPQuietListToolsAccess() -> NSData {
        guard let data = try? JSONEncoder().encode(mcpQuietListToolsAccess) else {
            fatalError("PolicyRepository: Failed to encode MCP quiet list tools access — this is a bug")
        }
        return data as NSData
    }

    private static let mcpQuietListToolsFlagName = "mcp_quiet_list_tools_enabled"

    // MARK: - Bundle updater signatures

    func bundleUpdaterSignatures() -> [BundleUpdaterSignature] {
        storage.withLock { $0.bundleUpdaterSignatures }
    }

    func setBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        storage.withLock { $0.bundleUpdaterSignatures = signatures }
        database.saveBundleUpdaterSignatures(signatures)
    }

    func encodedBundleUpdaterSignatures() -> NSData {
        let signatures = storage.withLock { $0.bundleUpdaterSignatures }
        guard let data = try? JSONEncoder().encode(signatures) else {
            fatalError("PolicyRepository: Failed to encode bundle updater signatures — this is a bug")
        }
        return data as NSData
    }

    func encodedDisabledBaselineAllowlist() -> NSData {
        guard let data = try? JSONEncoder().encode(disabledBaselineAllowlist()) else {
            fatalError("PolicyRepository: Failed to encode disabled baseline allowlist — this is a bug")
        }
        return data as NSData
    }

    // MARK: - Signature issue

    var hasPendingSignatureIssue: Bool {
        storage.withLock { $0.hasPendingSignatureIssue }
    }

    func pendingSignatureIssueNotification() -> SignatureIssueNotification? {
        storage.withLock { state -> SignatureIssueNotification? in
            guard state.hasPendingSignatureIssue else { return nil }
            return SignatureIssueNotification(
                suspectRulesData: encodedSuspectRows(state.pendingSuspectUserRules ?? []),
                suspectAllowlistData: encodedSuspectRows(state.pendingSuspectUserAllowlist ?? []),
                suspectAncestorAllowlistData: encodedSuspectRows(state.pendingSuspectUserAncestorAllowlist ?? []),
                suspectQuietListData: encodedSuspectRows(state.pendingSuspectUserQuietList ?? []),
                suspectJailRulesData: encodedSuspectRows(state.pendingSuspectUserJailRules ?? []),
                suspectBundleUpdaterSignaturesData: encodedSuspectRows(state.pendingSuspectBundleUpdaterSignatures ?? []),
                suspectDisabledBaselineSigningIDsData: encodedSuspectRows(state.pendingSuspectUserDisabledBaselineSigningIDs ?? []),
                suspectFeatureFlagsData: encodedSuspectRows(state.pendingSuspectFeatureFlags ?? []),
                suspectCELRulesData: encodedSuspectRows(state.pendingSuspectUserCELRules ?? [])
            )
        }
    }

    /// Approve writes each suspect table back with a new signature. Reject
    /// writes each suspect table as empty. A table that verified keeps its rows.
    /// The state changes only after the database commits, so a rolled back
    /// write keeps the issue pending and the suspect tables as before (AR-30).
    @discardableResult
    func resolveSignatureIssue(_ decision: SignatureIssueDecision) -> SignatureIssueResolutionOutcome {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let suspectCELRules = storage.withLock { $0.pendingSuspectUserCELRules }.map { rows in
            Self.celRulesToRestore(from: rows, decision: decision)
        }
        let resolution = storage.withLock { state -> SignatureIssueResolution in
            let userRuleTables = state.userRuleTables(
                restoredCELRules: tableReplacement(forSuspect: suspectCELRules, decision: decision),
                decision: decision
            )
            let resolution = SignatureIssueResolution(
                userRules: userRuleTables.userRules,
                userAllowlist: tableReplacement(forSuspect: state.pendingSuspectUserAllowlist, decision: decision),
                userAncestorAllowlist: tableReplacement(forSuspect: state.pendingSuspectUserAncestorAllowlist, decision: decision),
                userQuietList: tableReplacement(forSuspect: state.pendingSuspectUserQuietList, decision: decision),
                userJailRules: tableReplacement(forSuspect: state.pendingSuspectUserJailRules, decision: decision),
                userCELRules: userRuleTables.userCELRules,
                bundleUpdaterSignatures: tableReplacement(forSuspect: state.pendingSuspectBundleUpdaterSignatures, decision: decision),
                userDisabledBaselineSigningIDs: tableReplacement(forSuspect: state.pendingSuspectUserDisabledBaselineSigningIDs, decision: decision),
                featureFlags: tableReplacement(forSuspect: state.pendingSuspectFeatureFlags, decision: decision)
            )
            return resolution
        }
        switch database.saveSignatureIssueResolution(resolution) {
        case .rolledBack:
            logger.error("PolicyRepository: The signature issue resolution rolled back — the issue stays pending")
            return .failed
        case .committed:
            storage.withLock { $0.apply(resolution) }
            return .resolved
        }
    }

    /// A suspect CEL rule passes the same check as a new save before approve
    /// restores it. A rule that fails the check is not restored.
    private static func celRulesToRestore(from suspectRows: [CELRuleDefinition], decision: SignatureIssueDecision) -> [CELRuleDefinition] {
        switch decision {
        case .reject:
            return suspectRows
        case .approve:
            return suspectRows.filter { definition in
                guard rejection(of: definition) != nil else { return true }
                logger.error("PolicyRepository: Not restoring suspect CEL rule \(definition.id.uuidString, privacy: .public) because it fails the save check")
                return false
            }
        }
    }

    // MARK: - Encoded views for broadcasting

    /// The managed and user rules are CEL rules, so the lists that these
    /// selectors send are always empty JSON arrays. The selectors stay for
    /// apps of an earlier version (AR-16).
    func encodedManagedRules() -> NSData {
        Self.emptyRuleList
    }

    func encodedUserRules() -> NSData {
        Self.emptyRuleList
    }

    private static var emptyRuleList: NSData {
        Data("[]".utf8) as NSData
    }

    func encodedUserCELRules() -> NSData {
        let rules = storage.withLock { $0.userCELRules }
        return CELRuleJSONArray.encoded(rules, ruleID: \.id) { ruleID in
            logger.fault("PolicyRepository: user CEL rule \(ruleID.uuidString, privacy: .public) does not encode, so the encoded user CEL rules leave it out")
        } as NSData
    }

    func encodedManagedAllowlist() -> NSData {
        let entries = storage.withLock { $0.managedAllowlist }
        guard let data = try? JSONEncoder().encode(entries) else {
            fatalError("PolicyRepository: Failed to encode managed allowlist — this is a bug")
        }
        return data as NSData
    }

    func encodedUserAllowlist() -> NSData {
        let entries = storage.withLock { $0.userAllowlist }
        guard let data = try? JSONEncoder().encode(entries) else {
            fatalError("PolicyRepository: Failed to encode user allowlist — this is a bug")
        }
        return data as NSData
    }

    func encodedManagedAncestorAllowlist() -> NSData {
        let entries = storage.withLock { $0.managedAncestorAllowlist }
        guard let data = try? JSONEncoder().encode(entries) else {
            fatalError("PolicyRepository: Failed to encode managed ancestor allowlist — this is a bug")
        }
        return data as NSData
    }

    func encodedUserAncestorAllowlist() -> NSData {
        let entries = storage.withLock { $0.userAncestorAllowlist }
        guard let data = try? JSONEncoder().encode(entries) else {
            fatalError("PolicyRepository: Failed to encode user ancestor allowlist — this is a bug")
        }
        return data as NSData
    }

    func encodedManagedQuietList() -> NSData {
        let entries = storage.withLock { $0.managedQuietList }
        guard let data = try? JSONEncoder().encode(entries) else {
            fatalError("PolicyRepository: Failed to encode managed quiet list — this is a bug")
        }
        return data as NSData
    }

    func encodedUserQuietList() -> NSData {
        let entries = storage.withLock { $0.userQuietList }
        guard let data = try? JSONEncoder().encode(entries) else {
            fatalError("PolicyRepository: Failed to encode user quiet list — this is a bug")
        }
        return data as NSData
    }

    func encodedManagedJailRules() -> NSData {
        let rules = storage.withLock { $0.managedJailRules }
        guard let data = try? JSONEncoder().encode(rules) else {
            fatalError("PolicyRepository: Failed to encode managed jail rules — this is a bug")
        }
        return data as NSData
    }

    func encodedUserJailRules() -> NSData {
        let rules = storage.withLock { $0.userJailRules }
        guard let data = try? JSONEncoder().encode(rules) else {
            fatalError("PolicyRepository: Failed to encode user jail rules — this is a bug")
        }
        return data as NSData
    }
}

private enum UserRuleMigrationStep {
    case finished(UserRuleMigrationOutcome)
    case save(UserRuleMigration)
}

/// The user rules go in front of the CEL rows, in their `user_rules` order.
/// Where an ID is in both tables, the CEL row wins and takes the position of
/// the user rule, and the user rule is dropped.
private struct UserRuleMigration {
    let userCELRules: [CELRuleDefinition]
    let migratedCount: Int

    init(migrating userRules: [CELRuleDefinition], into existingCELRules: [CELRuleDefinition]) {
        let existingIDs = Set(existingCELRules.map(\.id))
        let migratingIDs = Set(userRules.map(\.id))
        let front = userRules.map { userRule in
            guard let kept = existingCELRules.first(where: { $0.id == userRule.id }) else { return userRule }
            logger.error("PolicyRepository: Dropping user_rules row \(userRule.id.uuidString, privacy: .public) because user_cel_rules has a row with the same ID")
            return kept
        }
        userCELRules = front + existingCELRules.filter { !migratingIDs.contains($0.id) }
        migratedCount = userRules.filter { !existingIDs.contains($0.id) }.count
    }
}

private enum PresetCopyUpgradeStep {
    case finished(PresetCopyUpgradeOutcome)
    case save(PresetCopyUpgrade)
}

/// A stored rule is upgraded only when it equals, in every field, one of the
/// frozen previous versions with its UUID, and the current definition differs.
private struct PresetCopyUpgrade {
    let userCELRules: [CELRuleDefinition]
    let upgradedCount: Int

    init(
        upgrading storedRules: [CELRuleDefinition],
        previous: [UUID: [CELRuleDefinition]],
        current: [UUID: CELRuleDefinition]
    ) {
        var upgradedCount = 0
        userCELRules = storedRules.map { stored in
            guard previous[stored.id]?.contains(stored) == true,
                  let replacement = current[stored.id],
                  replacement != stored
            else { return stored }
            upgradedCount += 1
            return replacement
        }
        self.upgradedCount = upgradedCount
    }
}

private struct UserRuleTableReplacements {
    let userRules: TableReplacement<FAARule>
    let userCELRules: TableReplacement<CELRuleDefinition>
}

private extension PolicyRepository.State {
    /// A resolution moves every user rule that is still in `user_rules` to
    /// `user_cel_rules` in the same transaction. Approve moves every suspect
    /// row, also a row that does not compile: the deciding policy enforces
    /// such a row as deny-all. Reject discards the suspect rows.
    func userRuleTables(
        restoredCELRules: TableReplacement<CELRuleDefinition>,
        decision: SignatureIssueDecision
    ) -> UserRuleTableReplacements {
        guard !unmigratedUserRules.isEmpty || pendingSuspectUserRules != nil else {
            return UserRuleTableReplacements(userRules: .keep, userCELRules: restoredCELRules)
        }
        let migrating = acceptedSuspectUserRules(decision: decision) + unmigratedUserRules
        guard !migrating.isEmpty else {
            return UserRuleTableReplacements(userRules: .replace([]), userCELRules: restoredCELRules)
        }
        let migration = UserRuleMigration(migrating: migrating, into: restoredCELRules.rows(replacing: userCELRules))
        logger.notice("PolicyRepository: Moving \(migration.migratedCount, privacy: .public) user rule(s) to user_cel_rules with the signature issue resolution")
        return UserRuleTableReplacements(userRules: .replace([]), userCELRules: .replace(migration.userCELRules))
    }

    private func acceptedSuspectUserRules(decision: SignatureIssueDecision) -> [CELRuleDefinition] {
        switch decision {
        case .approve: (pendingSuspectUserRules ?? []).map(FAARuleTranslator.definition(for:))
        case .reject: []
        }
    }

    mutating func apply(_ resolution: SignatureIssueResolution) {
        if case .replace(let rules) = resolution.userRules {
            unmigratedUserRules = rules.map(FAARuleTranslator.definition(for:))
        }
        if case .replace(let entries) = resolution.userAllowlist { userAllowlist = entries }
        if case .replace(let entries) = resolution.userAncestorAllowlist { userAncestorAllowlist = entries }
        if case .replace(let entries) = resolution.userQuietList { userQuietList = entries }
        if case .replace(let rules) = resolution.userJailRules { userJailRules = rules }
        if case .replace(let rules) = resolution.userCELRules { userCELRules = rules }
        if case .replace(let signatures) = resolution.bundleUpdaterSignatures { bundleUpdaterSignatures = signatures }
        if case .replace(let signingIDs) = resolution.userDisabledBaselineSigningIDs { userDisabledBaselineSigningIDs = Set(signingIDs) }
        if case .replace(let flags) = resolution.featureFlags { featureFlags = flags }
        pendingSuspectUserRules = nil
        pendingSuspectUserAllowlist = nil
        pendingSuspectUserAncestorAllowlist = nil
        pendingSuspectUserQuietList = nil
        pendingSuspectUserJailRules = nil
        pendingSuspectUserCELRules = nil
        pendingSuspectBundleUpdaterSignatures = nil
        pendingSuspectUserDisabledBaselineSigningIDs = nil
        pendingSuspectFeatureFlags = nil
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

private func encodedSuspectRows<Row: Encodable>(_ rows: [Row]) -> NSData {
    guard let data = try? JSONEncoder().encode(rows) else {
        fatalError("PolicyRepository: Failed to encode suspect \(Row.self) rows — this is a bug")
    }
    return data as NSData
}

private extension Array where Element == FeatureFlag {
    mutating func replaceOrAppend(_ flag: FeatureFlag) {
        guard let index = firstIndex(where: { $0.id == flag.id }) else {
            append(flag)
            return
        }
        self[index] = flag
    }
}
