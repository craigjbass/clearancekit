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
    & FeatureFlagStore
    & BundleUpdaterSignatureStore
    & UserDisabledBaselineAllowlistStore

// MARK: - PolicyRepository

private extension PolicyRepository.State {
    var hasPendingSignatureIssue: Bool {
        pendingSuspectUserRules != nil
            || pendingSuspectUserAllowlist != nil
            || pendingSuspectUserAncestorAllowlist != nil
            || pendingSuspectUserQuietList != nil
            || pendingSuspectUserJailRules != nil
            || pendingSuspectBundleUpdaterSignatures != nil
            || pendingSuspectUserDisabledBaselineSigningIDs != nil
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

final class PolicyRepository: @unchecked Sendable {
    fileprivate struct State {
        var managedRules: [FAARule] = []
        var userRules: [FAARule] = []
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
        var pendingSuspectBundleUpdaterSignatures: [BundleUpdaterSignature]?
        var pendingSuspectUserDisabledBaselineSigningIDs: [String]?
        var featureFlags: [FeatureFlag] = []
        var mcpEnabled: Bool = false
        var bundleProtectionEnabled: Bool = true
        var advancedModeEnabled: Bool = false
        var managedAuditLogSensitiveFields: AuditLogSensitiveFields?
        var userAuditLogSensitiveFields: AuditLogSensitiveFields = .redacted
        var managedAuditLogAllowDecisions: AuditLogAllowDecisions?
        var userAuditLogAllowDecisions: AuditLogAllowDecisions = .omitted
        var mcpQuietListToolsAccess: MCPQuietListToolsAccess = .disabled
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
        managedRules: [FAARule] = [],
        managedAllowlist: [AllowlistEntry] = [],
        managedQuietList: [QuietListEntry] = [],
        managedJailRules: [JailRule] = [],
        xprotectEntries: [AllowlistEntry] = [],
        managedDisabledBaselineSigningIDs: Set<String> = [],
        managedAuditLogSensitiveFields: AuditLogSensitiveFields? = nil,
        managedAuditLogAllowDecisions: AuditLogAllowDecisions? = nil
    ) {
        var initialState = State()
        initialState.managedRules = managedRules
        initialState.managedAllowlist = managedAllowlist
        initialState.managedQuietList = managedQuietList
        initialState.managedJailRules = managedJailRules
        initialState.xprotectEntries = xprotectEntries
        initialState.managedDisabledBaselineSigningIDs = managedDisabledBaselineSigningIDs
        initialState.managedAuditLogSensitiveFields = managedAuditLogSensitiveFields
        initialState.managedAuditLogAllowDecisions = managedAuditLogAllowDecisions

        switch database.loadUserRulesResult() {
        case .ok(let rules):
            initialState.userRules = rules
        case .suspect(let rules):
            initialState.pendingSuspectUserRules = rules
            logger.warning("PolicyRepository: Signature issue for user_rules — awaiting GUI resolution")
        }

        switch database.loadUserAllowlistResult() {
        case .ok(let entries):
            initialState.userAllowlist = entries
        case .suspect(let entries):
            initialState.pendingSuspectUserAllowlist = entries
            logger.warning("PolicyRepository: Signature issue for user_allowlist — awaiting GUI resolution")
        }

        switch database.loadUserAncestorAllowlistResult() {
        case .ok(let entries):
            initialState.userAncestorAllowlist = entries
        case .suspect(let entries):
            // Ancestor allowlist entries bypass all policy rules, so the suspect
            // entries stay out of the filter until the GUI approves them.
            initialState.pendingSuspectUserAncestorAllowlist = entries
            logger.warning("PolicyRepository: Signature issue for user_ancestor_allowlist — \(entries.count) suspect entry/entries not applied, awaiting GUI resolution")
        }

        switch database.loadUserQuietListResult() {
        case .ok(let entries):
            initialState.userQuietList = entries
        case .suspect(let entries):
            initialState.pendingSuspectUserQuietList = entries
            logger.warning("PolicyRepository: Signature issue for user_quiet_list — \(entries.count) suspect entry/entries not applied, awaiting GUI resolution")
        }

        switch database.loadUserJailRulesResult() {
        case .ok(let rules):
            initialState.userJailRules = rules
        case .suspect(let rules):
            initialState.userJailRules = rules.map(\.lockedDown)
            initialState.pendingSuspectUserJailRules = rules
            logger.fault("PolicyRepository: Signature issue for user_jail_rules — keeping \(rules.count) suspect rule(s) applied with no allowed paths, awaiting GUI resolution")
        }

        switch database.loadFeatureFlagsResult() {
        case .ok(let flags):
            initialState.featureFlags = flags
            initialState.mcpEnabled = flags.first(where: { $0.id == FeatureFlagID.mcpServerEnabled })?.enabled ?? false
            initialState.bundleProtectionEnabled = flags.first(where: { $0.id == FeatureFlagID.bundleProtectionEnabled })?.enabled ?? true
            initialState.advancedModeEnabled = flags.first(where: { $0.id == FeatureFlagID.advancedModeEnabled })?.enabled ?? false
            initialState.userAuditLogSensitiveFields = auditLogSensitiveFields(from: flags)
            initialState.userAuditLogAllowDecisions = auditLogAllowDecisions(from: flags)
            initialState.mcpQuietListToolsAccess = storedMCPQuietListToolsAccess(from: flags)
        case .suspect:
            // Signature failure on feature flags: disable MCP (safe default),
            // keep bundle protection ON (kill-switch should default to maximum
            // protection if the row is missing or tampered with), and turn
            // advanced mode OFF (matches first-launch default). The audit log
            // flags are left out, so the audit log redacts the sensitive fields
            // and writes denied accesses only. The MCP quiet list tools flag is
            // left out, so the quiet list tools stay disabled.
            logger.warning("PolicyRepository: Signature issue for feature_flags — disabling MCP server, leaving bundle protection enabled, disabling advanced mode, redacting audit log paths, omitting audit log allow decisions, disabling MCP quiet list tools")
            initialState.featureFlags = [
                FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: false),
                FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: true),
                FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: false),
            ]
            initialState.mcpEnabled = false
            initialState.bundleProtectionEnabled = true
            initialState.advancedModeEnabled = false
        }

        switch database.loadUserDisabledBaselineSigningIDsResult() {
        case .ok(let signingIDs):
            initialState.userDisabledBaselineSigningIDs = Set(signingIDs)
        case .suspect(let signingIDs):
            initialState.userDisabledBaselineSigningIDs = Set(baselineAllowlist.map(\.signingID))
            initialState.pendingSuspectUserDisabledBaselineSigningIDs = signingIDs
            logger.fault("PolicyRepository: Signature issue for user_disabled_baseline_allowlist — ignoring \(signingIDs.count) suspect signing ID(s) and disabling every baseline entry, awaiting GUI resolution")
        }

        switch database.loadBundleUpdaterSignaturesResult() {
        case .ok(let signatures):
            initialState.bundleUpdaterSignatures = signatures
        case .suspect(let signatures):
            initialState.pendingSuspectBundleUpdaterSignatures = signatures
            logger.warning("PolicyRepository: Signature issue for bundle_updater_signatures — \(signatures.count) suspect signature(s) not applied, awaiting GUI resolution")
        }

        self.storage = OSAllocatedUnfairLock(initialState: initialState)
        self.database = database
    }

    // MARK: - Resync

    func resync(
        managedRules: [FAARule],
        managedAllowlist: [AllowlistEntry],
        managedQuietList: [QuietListEntry],
        managedJailRules: [JailRule],
        xprotectEntries: [AllowlistEntry],
        managedDisabledBaselineSigningIDs: Set<String>,
        managedAuditLogSensitiveFields: AuditLogSensitiveFields?,
        managedAuditLogAllowDecisions: AuditLogAllowDecisions?
    ) {
        storage.withLock {
            $0.managedRules = managedRules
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

    func mergedRules() -> [FAARule] {
        storage.withLock { state in
            let lockedDownSuspectRules = (state.pendingSuspectUserRules ?? []).map(\.lockedDown)
            return faaPolicy + state.managedRules + state.userRules + lockedDownSuspectRules
        }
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

    func managedRules() -> [FAARule] {
        storage.withLock { $0.managedRules }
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

    func addRule(_ rule: FAARule) -> UserEntryAddOutcome {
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
        return .added
    }

    func updateRule(_ rule: FAARule) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let rules: [FAARule]? = storage.withLock { state in
            guard let index = state.userRules.firstIndex(where: { $0.id == rule.id }) else { return nil }
            state.userRules[index] = rule
            return state.userRules
        }
        guard let rules else {
            logger.error("PolicyRepository: updateRule — rule \(rule.id.uuidString, privacy: .public) not found")
            return
        }
        database.saveUserRules(rules)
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
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.mcpEnabled = enabled
            if let index = state.featureFlags.firstIndex(where: { $0.id == FeatureFlagID.mcpServerEnabled }) {
                state.featureFlags[index] = FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: enabled)
            } else {
                state.featureFlags.append(FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: enabled))
            }
            return state.featureFlags
        }
        database.saveFeatureFlags(flags)
    }

    var bundleProtectionEnabled: Bool {
        storage.withLock { $0.bundleProtectionEnabled }
    }

    func setBundleProtectionEnabled(_ enabled: Bool) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.bundleProtectionEnabled = enabled
            if let index = state.featureFlags.firstIndex(where: { $0.id == FeatureFlagID.bundleProtectionEnabled }) {
                state.featureFlags[index] = FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: enabled)
            } else {
                state.featureFlags.append(FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: enabled))
            }
            return state.featureFlags
        }
        database.saveFeatureFlags(flags)
    }

    var advancedModeEnabled: Bool {
        storage.withLock { $0.advancedModeEnabled }
    }

    func setAdvancedModeEnabled(_ enabled: Bool) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.advancedModeEnabled = enabled
            if let index = state.featureFlags.firstIndex(where: { $0.id == FeatureFlagID.advancedModeEnabled }) {
                state.featureFlags[index] = FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: enabled)
            } else {
                state.featureFlags.append(FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: enabled))
            }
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
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.userAuditLogSensitiveFields = sensitiveFields
            state.featureFlags.removeAll { $0.id == FeatureFlagID.auditLogSensitiveFieldsPublic }
            state.featureFlags.append(flag)
            return state.featureFlags
        }
        database.saveFeatureFlags(flags)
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
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.userAuditLogAllowDecisions = allowDecisions
            state.featureFlags.removeAll { $0.id == FeatureFlagID.auditLogAllowDecisionsLogged }
            state.featureFlags.append(flag)
            return state.featureFlags
        }
        database.saveFeatureFlags(flags)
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
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let flags = storage.withLock { state -> [FeatureFlag] in
            state.mcpQuietListToolsAccess = access
            state.featureFlags.removeAll { $0.id == FeatureFlagID.mcpQuietListToolsEnabled }
            state.featureFlags.append(flag)
            return state.featureFlags
        }
        database.saveFeatureFlags(flags)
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
                suspectDisabledBaselineSigningIDsData: encodedSuspectRows(state.pendingSuspectUserDisabledBaselineSigningIDs ?? [])
            )
        }
    }

    /// Approve writes each suspect table back with a new signature. Reject
    /// writes each suspect table as empty. A table that verified keeps its rows.
    func resolveSignatureIssue(_ decision: SignatureIssueDecision) {
        persistenceLock.lock()
        defer { persistenceLock.unlock() }
        let resolution = storage.withLock { state -> SignatureIssueResolution in
            let resolution = SignatureIssueResolution(
                userRules: tableReplacement(forSuspect: state.pendingSuspectUserRules, decision: decision),
                userAllowlist: tableReplacement(forSuspect: state.pendingSuspectUserAllowlist, decision: decision),
                userAncestorAllowlist: tableReplacement(forSuspect: state.pendingSuspectUserAncestorAllowlist, decision: decision),
                userQuietList: tableReplacement(forSuspect: state.pendingSuspectUserQuietList, decision: decision),
                userJailRules: tableReplacement(forSuspect: state.pendingSuspectUserJailRules, decision: decision),
                bundleUpdaterSignatures: tableReplacement(forSuspect: state.pendingSuspectBundleUpdaterSignatures, decision: decision),
                userDisabledBaselineSigningIDs: tableReplacement(forSuspect: state.pendingSuspectUserDisabledBaselineSigningIDs, decision: decision)
            )
            state.apply(resolution)
            return resolution
        }
        database.saveSignatureIssueResolution(resolution)
    }

    // MARK: - Encoded views for broadcasting

    func encodedManagedRules() -> NSData {
        let rules = storage.withLock { $0.managedRules }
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
        if case .replace(let signatures) = resolution.bundleUpdaterSignatures { bundleUpdaterSignatures = signatures }
        if case .replace(let signingIDs) = resolution.userDisabledBaselineSigningIDs { userDisabledBaselineSigningIDs = Set(signingIDs) }
        pendingSuspectUserRules = nil
        pendingSuspectUserAllowlist = nil
        pendingSuspectUserAncestorAllowlist = nil
        pendingSuspectUserQuietList = nil
        pendingSuspectUserJailRules = nil
        pendingSuspectBundleUpdaterSignatures = nil
        pendingSuspectUserDisabledBaselineSigningIDs = nil
    }
}

private func encodedSuspectRows<Row: Encodable>(_ rows: [Row]) -> NSData {
    guard let data = try? JSONEncoder().encode(rows) else {
        fatalError("PolicyRepository: Failed to encode suspect \(Row.self) rows — this is a bug")
    }
    return data as NSData
}

private func auditLogSensitiveFields(from flags: [FeatureFlag]) -> AuditLogSensitiveFields {
    let isPublic = flags.first { $0.id == FeatureFlagID.auditLogSensitiveFieldsPublic }?.enabled ?? false
    return isPublic ? .visible : .redacted
}

private func auditLogAllowDecisions(from flags: [FeatureFlag]) -> AuditLogAllowDecisions {
    let isLogged = flags.first { $0.id == FeatureFlagID.auditLogAllowDecisionsLogged }?.enabled ?? false
    return isLogged ? .logged : .omitted
}

private func storedMCPQuietListToolsAccess(from flags: [FeatureFlag]) -> MCPQuietListToolsAccess {
    let isEnabled = flags.first { $0.id == FeatureFlagID.mcpQuietListToolsEnabled }?.enabled ?? false
    return isEnabled ? .enabled : .disabled
}
