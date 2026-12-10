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
    func saveUserRules(_ rules: [FAARule])
}

protocol UserAllowlistStore: AnyObject {
    func loadUserAllowlistResult() -> DatabaseLoadResult<AllowlistEntry>
    func saveUserAllowlist(_ entries: [AllowlistEntry])
}

/// Resolving a signature issue replaces every suspect table in one transaction.
protocol SignatureIssueResolutionStore: AnyObject {
    func saveSignatureIssueResolution(_ resolution: SignatureIssueResolution)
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

    var celShadowModeEnabled: Bool {
        isFeatureFlagEnabled(FeatureFlagID.celShadowModeEnabled, whenMissing: .off)
    }

    var celEngineDecides: Bool {
        switch managedCELEngineManagement {
        case .lockedOnByProfile: return true
        case .userSetting: return isFeatureFlagEnabled(FeatureFlagID.celEngineDecides, whenMissing: .on)
        }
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
            // kill-switch defaults to maximum protection), turn advanced
            // mode and CEL shadow mode OFF (matches first-launch default), and
            // keep the CEL engine deciding (the owner chose CEL as the
            // default). The audit log flags are left out, so the audit log redacts the
            // sensitive fields and writes denied accesses only. The MCP quiet
            // list tools flag is left out, so the quiet list tools stay
            // disabled.
            featureFlags = [
                FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: PolicyRepository.mcpServerFlagName, enabled: false),
                FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: PolicyRepository.bundleProtectionFlagName, enabled: true),
                FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: PolicyRepository.advancedModeFlagName, enabled: false),
                FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: PolicyRepository.celShadowModeFlagName, enabled: false),
                FeatureFlag(id: FeatureFlagID.celEngineDecides, name: PolicyRepository.celEngineDecidesFlagName, enabled: true),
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

/// A user FAARule that does not compile to CEL is not saved: under fail
/// closed it would deny every access on its path.
enum RuleSaveResult: Equatable {
    case saved
    case duplicateID
    case ruleNotFound
    case compileFailed(CELError)
}

enum CELEngineSettingSaveResult: Equatable {
    case saved
    case refusedByManagedSetting
}

enum CELRuleSaveResult: Equatable {
    case saved
    case duplicateID
    case ruleNotFound
    case rejected(CELRuleCompileError)
    case invalidAuthorizationSessionDuration
    case reservedRuleID
}

final class PolicyRepository: @unchecked Sendable {
    fileprivate struct State {
        // The FAAPolicy rules as parsed. Only the old engine and the app's
        // managed FAARule list read them, until the old engine is removed (#207).
        var managedFAARules: [FAARule] = []
        var userRules: [FAARule] = []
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
        var managedCELEngineManagement: CELEngineManagement = .userSetting
        var bundleUpdaterSignatures: [BundleUpdaterSignature] = []
    }

    private let storage: OSAllocatedUnfairLock<State>
    private let database: PolicyDatabaseProtocol
    /// Each mutation holds this lock from its state change until its save
    /// returns, so the saves reach the database in the order of the state
    /// changes. It is a separate NSLock because a save does SQLite and
    /// keychain I/O, and `storage` must not be held across blocking work.
    private let persistenceLock = NSLock()

    init(
        database: PolicyDatabaseProtocol,
        managedFAARules: [FAARule] = [],
        managedCELRules: [CELRuleDefinition] = [],
        managedAllowlist: [AllowlistEntry] = [],
        managedQuietList: [QuietListEntry] = [],
        managedJailRules: [JailRule] = [],
        xprotectEntries: [AllowlistEntry] = [],
        managedDisabledBaselineSigningIDs: Set<String> = [],
        managedAuditLogSensitiveFields: AuditLogSensitiveFields? = nil,
        managedAuditLogAllowDecisions: AuditLogAllowDecisions? = nil,
        managedCELEngineManagement: CELEngineManagement = .userSetting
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
        initialState.managedCELEngineManagement = managedCELEngineManagement

        // A suspect table stays out of the filter until the GUI resolves the
        // signature issue. Ancestor allowlist entries bypass all policy rules,
        // so they never become active without that approval.
        Self.loadSignedTable(database.loadUserRulesResult(), table: "user_rules", active: \.userRules, activeValue: { $0 }, suspect: \.pendingSuspectUserRules, into: &initialState)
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
        managedAuditLogAllowDecisions: AuditLogAllowDecisions?,
        managedCELEngineManagement: CELEngineManagement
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
            $0.managedCELEngineManagement = managedCELEngineManagement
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

    /// The managed rules keep the order of the old engine: the `FAAPolicy`
    /// rules come before the `CELRules` rules. The user FAARules come before
    /// the user CEL rules for the same reason.
    func policySources() -> CELPolicySources {
        storage.withLock { state in
            CELPolicySources(
                builtinRules: builtinCELRules,
                managedRules: state.managedRules,
                userRules: (state.userRules + (state.pendingSuspectUserRules ?? []).map(\.lockedDown)).map(FAARuleTranslator.definition(for:))
                    + state.userCELRules + (state.pendingSuspectUserCELRules ?? []).map(\.lockedDown)
            )
        }
    }

    /// The FAARules of the old engine, in the order of the old engine. Only
    /// `EnforcedPolicy` and the CEL shadow evaluator read them, until the old
    /// engine is removed (#207).
    func legacyEngineRules() -> [FAARule] {
        storage.withLock { state in
            faaPolicy + state.managedFAARules + state.userRules + (state.pendingSuspectUserRules ?? []).map(\.lockedDown)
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

    // MARK: - Rule mutations

    func addRule(_ rule: FAARule) -> RuleSaveResult {
        if case .failure(let error) = FAARuleTranslator.compile(rule) {
            logger.error("PolicyRepository: addRule — rule \(rule.id.uuidString, privacy: .public) does not compile to CEL: \(String(describing: error), privacy: .public)")
            return .compileFailed(error)
        }
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [FAARule]? = storage.withLock { state in
            guard !state.userRules.contains(where: { $0.id == rule.id }) else { return nil }
            state.userRules.append(rule)
            return state.userRules
        }
        guard let rules else {
            logger.error("PolicyRepository: addRule — id \(rule.id.uuidString, privacy: .public) already exists")
            return .duplicateID
        }
        database.saveUserRules(rules)
        return .saved
    }

    @discardableResult
    func updateRule(_ rule: FAARule) -> RuleSaveResult {
        if case .failure(let error) = FAARuleTranslator.compile(rule) {
            logger.error("PolicyRepository: updateRule — rule \(rule.id.uuidString, privacy: .public) does not compile to CEL: \(String(describing: error), privacy: .public)")
            return .compileFailed(error)
        }
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [FAARule]? = storage.withLock { state in
            guard let index = state.userRules.firstIndex(where: { $0.id == rule.id }) else { return nil }
            state.userRules[index] = rule
            return state.userRules
        }
        guard let rules else {
            logger.error("PolicyRepository: updateRule — rule \(rule.id.uuidString, privacy: .public) not found")
            return .ruleNotFound
        }
        database.saveUserRules(rules)
        return .saved
    }

    func removeRule(ruleID: UUID) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules = storage.withLock { state -> [FAARule] in
            state.userRules.removeAll { $0.id == ruleID }
            return state.userRules
        }
        database.saveUserRules(rules)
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

    var celShadowModeEnabled: Bool {
        storage.withLock { $0.celShadowModeEnabled }
    }

    func setCELShadowModeEnabled(_ enabled: Bool) {
        let flag = FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: Self.celShadowModeFlagName, enabled: enabled)
        saveFeatureFlag(flag)
    }

    var celEngineDecides: Bool {
        storage.withLock { $0.celEngineDecides }
    }

    var celEngineManagement: CELEngineManagement {
        storage.withLock { $0.managedCELEngineManagement }
    }

    func setCELEngineDecides(_ enabled: Bool) -> CELEngineSettingSaveResult {
        if !enabled && celEngineManagement == .lockedOnByProfile {
            logger.warning("PolicyRepository: Refusing to turn the CEL engine off — a configuration profile locks it on")
            return .refusedByManagedSetting
        }
        let flag = FeatureFlag(id: FeatureFlagID.celEngineDecides, name: Self.celEngineDecidesFlagName, enabled: enabled)
        saveFeatureFlag(flag)
        return .saved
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
    fileprivate static let celShadowModeFlagName = "cel_shadow_mode_enabled"
    fileprivate static let celEngineDecidesFlagName = "cel_engine_decides"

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
    func resolveSignatureIssue(_ decision: SignatureIssueDecision) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let suspectCELRules = storage.withLock { $0.pendingSuspectUserCELRules }.map { rows in
            Self.celRulesToRestore(from: rows, decision: decision)
        }
        let resolution = storage.withLock { state -> SignatureIssueResolution in
            let resolution = SignatureIssueResolution(
                userRules: tableReplacement(forSuspect: state.pendingSuspectUserRules, decision: decision),
                userAllowlist: tableReplacement(forSuspect: state.pendingSuspectUserAllowlist, decision: decision),
                userAncestorAllowlist: tableReplacement(forSuspect: state.pendingSuspectUserAncestorAllowlist, decision: decision),
                userQuietList: tableReplacement(forSuspect: state.pendingSuspectUserQuietList, decision: decision),
                userJailRules: tableReplacement(forSuspect: state.pendingSuspectUserJailRules, decision: decision),
                userCELRules: tableReplacement(forSuspect: suspectCELRules, decision: decision),
                bundleUpdaterSignatures: tableReplacement(forSuspect: state.pendingSuspectBundleUpdaterSignatures, decision: decision),
                userDisabledBaselineSigningIDs: tableReplacement(forSuspect: state.pendingSuspectUserDisabledBaselineSigningIDs, decision: decision),
                featureFlags: tableReplacement(forSuspect: state.pendingSuspectFeatureFlags, decision: decision)
            )
            state.apply(resolution)
            return resolution
        }
        database.saveSignatureIssueResolution(resolution)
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

    func encodedManagedRules() -> NSData {
        let rules = storage.withLock { $0.managedFAARules }
        guard let data = try? JSONEncoder().encode(rules) else {
            fatalError("PolicyRepository: Failed to encode managed rules — this is a bug")
        }
        return data as NSData
    }

    func encodedUserRules() -> NSData {
        let rules = storage.withLock { $0.userRules }
        guard let data = try? JSONEncoder().encode(rules) else {
            fatalError("PolicyRepository: Failed to encode user rules — this is a bug")
        }
        return data as NSData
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

private extension PolicyRepository.State {
    mutating func apply(_ resolution: SignatureIssueResolution) {
        if case .replace(let rules) = resolution.userRules { userRules = rules }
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
