//
//  Database.swift
//  opfilter
//
//  SQLite-backed persistent store for user rules and allowlist entries.
//  Each signed table is written and read as a whole; TableSignatureService
//  seals each write and gives the verdict for each load.
//

import Foundation
import os
import SQLite3

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "database")

private let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

// MARK: - SQLiteBinding

enum SQLiteBinding {
    case text(String)
    case int(Int)
    case blob(Data)
    case null
}

// MARK: - Database

enum TransactionOutcome: Equatable {
    case committed
    case rolledBack
}

final class Database {
    let directory: URL
    private var db: OpaquePointer?
    private var savepointDepth = 0
    private var pendingEpochWrites: [(table: SignedTable, epoch: UInt64)] = []
    private let signatureService: TableSignatureService
    private let keyMigration: SigningKeyMigration

    init(directory: URL, signatureService: TableSignatureService, keyMigration: SigningKeyMigration) {
        self.directory = directory
        self.signatureService = signatureService
        self.keyMigration = keyMigration

        do {
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            fatalError("Database: Failed to create directory: \(error)")
        }

        let dbPath = directory.appendingPathComponent("store.db").path
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(dbPath, &db, flags, nil) == SQLITE_OK else {
            fatalError("Database: Failed to open at \(dbPath): \(errorMessage)")
        }

        try? FileManager.default.setAttributes(
            [.posixPermissions: 0o600],
            ofItemAtPath: dbPath
        )

        execute("PRAGMA journal_mode=WAL")
        execute("PRAGMA foreign_keys=ON")

        runMigrations()
        migrateAclIfNeeded()
    }

    deinit {
        sqlite3_close(db)
    }

    // MARK: - SQL primitives

    func execute(_ sql: String, bindings: [SQLiteBinding] = []) {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            fatalError("Database: Prepare failed for: \(sql) — \(errorMessage)")
        }
        defer { sqlite3_finalize(stmt) }
        applyBindings(stmt!, bindings)
        let result = sqlite3_step(stmt)
        guard result == SQLITE_DONE || result == SQLITE_ROW else {
            fatalError("Database: Execute failed for: \(sql) — \(errorMessage)")
        }
    }

    func query(_ sql: String, bindings: [SQLiteBinding] = [], row: (OpaquePointer) -> Void) {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else {
            fatalError("Database: Prepare failed for: \(sql) — \(errorMessage)")
        }
        defer { sqlite3_finalize(stmt) }
        applyBindings(stmt!, bindings)
        while sqlite3_step(stmt) == SQLITE_ROW {
            row(stmt!)
        }
    }

    /// Uses savepoints so that a signed write can run inside a migration.
    /// Epochs are written to the keychain only after the outermost savepoint
    /// is released. A keychain epoch ahead of the disk epoch reads as a
    /// replay, so a rolled-back write must leave the keychain unchanged.
    @discardableResult
    func inTransaction(_ body: () throws(SignedWriteFailure) -> Void) -> TransactionOutcome {
        let savepoint = "write_\(savepointDepth)"
        let pendingEpochCountAtStart = pendingEpochWrites.count
        execute("SAVEPOINT \(savepoint)")
        savepointDepth += 1
        defer { savepointDepth -= 1 }
        do {
            try body()
        } catch {
            execute("ROLLBACK TO \(savepoint)")
            execute("RELEASE \(savepoint)")
            pendingEpochWrites.removeSubrange(pendingEpochCountAtStart...)
            logger.error("Database: Rolled back a signed write — \(String(describing: error))")
            return .rolledBack
        }
        execute("RELEASE \(savepoint)")
        guard savepointDepth == 1 else { return .committed }
        for (table, epoch) in pendingEpochWrites {
            signatureService.recordCommittedEpoch(epoch, table: table.name)
        }
        pendingEpochWrites = []
        return .committed
    }

    private func applyBindings(_ stmt: OpaquePointer, _ bindings: [SQLiteBinding]) {
        for (index, binding) in bindings.enumerated() {
            let col = Int32(index + 1)
            switch binding {
            case .text(let s):
                s.withCString { cStr in
                    checkBind(sqlite3_bind_text(stmt, col, cStr, -1, sqliteTransient))
                }
            case .int(let i):
                checkBind(sqlite3_bind_int64(stmt, col, Int64(i)))
            case .blob(let data):
                data.withUnsafeBytes { ptr in
                    checkBind(sqlite3_bind_blob(stmt, col, ptr.baseAddress, Int32(data.count), sqliteTransient))
                }
            case .null:
                checkBind(sqlite3_bind_null(stmt, col))
            }
        }
    }

    private func checkBind(_ result: Int32) {
        guard result == SQLITE_OK else {
            fatalError("Database: Bind failed with code \(result): \(errorMessage)")
        }
    }

    private var errorMessage: String {
        String(cString: sqlite3_errmsg(db))
    }

    // MARK: - Migrations

    private func runMigrations() {
        createSchemaMigrationsTable(self)

        let applied = appliedMigrationVersions()
        for migration in allMigrations {
            guard !applied.contains(migration.version) else { continue }
            logger.info("Database: Running migration \(migration.version, privacy: .public): \(migration.name, privacy: .public)")
            inTransaction {
                migration.up(self)
                execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    bindings: [.int(migration.version), .text(ISO8601DateFormatter().string(from: Date()))]
                )
            }
            logger.info("Database: Completed migration \(migration.version, privacy: .public)")
        }
    }

    private func appliedMigrationVersions() -> Set<Int> {
        var versions: Set<Int> = []
        query("SELECT version FROM schema_migrations") { stmt in
            versions.insert(Int(sqlite3_column_int64(stmt, 0)))
        }
        return versions
    }

    // MARK: - Signed table load and replace

    private func loadResult<Row>(_ table: SignedTable, rows: [Row], content: Data) -> DatabaseLoadResult<Row> {
        switch checkSignature(table: table, content: content) {
        case .verified, .uninitialized:
            logger.info("Database: Loaded \(rows.count, privacy: .public) row(s) from \(table.name, privacy: .public)")
            return .ok(rows)
        case .suspect:
            logger.error("Database: Signature verification failed for \(table.name, privacy: .public) — \(rows.count, privacy: .public) suspect row(s)")
            return .suspect(rows)
        }
    }

    @discardableResult
    private func replace(_ table: SignedTable, content: Data, insertRows: () -> Void) -> TransactionOutcome {
        inTransaction { () throws(SignedWriteFailure) in
            try replaceRows(of: table, content: content, insertRows: insertRows)
        }
    }

    private func replaceRows(of table: SignedTable, content: Data, insertRows: () -> Void) throws(SignedWriteFailure) {
        execute(table.deleteAllStatement)
        insertRows()
        try updateSignature(table: table, content: content)
    }

    private func canonicalContent(of table: SignedTable) -> Data {
        switch table {
        case .userRules:                     canonicalJSON(readUserRules(), id: \.id)
        case .userAllowlist:                 canonicalJSON(readUserAllowlist(), id: \.id)
        case .userAncestorAllowlist:         canonicalJSON(readUserAncestorAllowlist(), id: \.id)
        case .userQuietList:                 canonicalJSON(readUserQuietList(), id: \.id)
        case .userJailRules:                 canonicalJSON(readUserJailRules(), id: \.id)
        case .userCELRules:                  canonicalJSON(readUserCELRules().decoded, id: \.id)
        case .featureFlags:                  canonicalJSON(readFeatureFlags(), id: \.id)
        case .bundleUpdaterSignatures:       canonicalJSON(readBundleUpdaterSignatures(), id: \.id)
        case .userDisabledBaselineAllowlist: canonicalDisabledBaselineJSON(readUserDisabledBaselineSigningIDs())
        }
    }

    // MARK: - User Rules

    func loadUserRulesResult() -> DatabaseLoadResult<FAARule> {
        let rules = readUserRules()
        return loadResult(.userRules, rows: rules, content: canonicalJSON(rules, id: \.id))
    }

    /// One transaction: `user_rules` becomes empty and `user_cel_rules` holds
    /// the migrated rows. Both tables get a new signature, or neither does.
    func saveUserRuleMigration(_ celRules: [CELRuleDefinition]) -> TransactionOutcome {
        inTransaction { () throws(SignedWriteFailure) in
            try replaceRows(of: .userRules, content: canonicalJSON([FAARule](), id: \.id)) {}
            try replaceRows(of: .userCELRules, content: canonicalJSON(celRules, id: \.id)) { celRules.forEach(insertCELRule) }
        }
    }

    private func readUserRules() -> [FAARule] {
        var rules: [FAARule] = []
        query("""
            SELECT id, protected_path_prefix,
                   allowed_process_paths, allowed_signatures,
                   allowed_ancestor_process_paths, allowed_ancestor_signatures,
                   enforce_on_write_only, require_valid_signing,
                   authorized_signatures, requires_authorization,
                   authorization_session_duration, double_star_parent_matching,
                   responsible_process_checks
            FROM user_rules ORDER BY rowid
        """) { stmt in
            if let rule = ruleFromRow(stmt) {
                rules.append(rule)
            }
        }
        return rules
    }

    private func insertRule(_ rule: FAARule) {
        execute("""
            INSERT INTO user_rules
                (id, protected_path_prefix,
                 allowed_process_paths, allowed_signatures,
                 allowed_ancestor_process_paths, allowed_ancestor_signatures,
                 enforce_on_write_only, require_valid_signing,
                 authorized_signatures, requires_authorization,
                 authorization_session_duration, double_star_parent_matching,
                 responsible_process_checks)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, bindings: [
            .text(rule.id.uuidString),
            .text(rule.protectedPathPrefix),
            .text(encodeStringArray(rule.allowedProcessPaths)),
            .text(encodeSignatureArray(rule.allowedSignatures)),
            .text(encodeStringArray(rule.allowedAncestorProcessPaths)),
            .text(encodeSignatureArray(rule.allowedAncestorSignatures)),
            .int(rule.enforceOnWriteOnly ? 1 : 0),
            .int(rule.requireValidSigning ? 1 : 0),
            .text(encodeSignatureArray(rule.authorizedSignatures)),
            .int(rule.requiresAuthorization ? 1 : 0),
            .int(Int(rule.authorizationSessionDuration)),
            .text(rule.doubleStarParentMatching.rawValue),
            columnTextForResponsibleProcessChecks(rule.responsibleProcessChecks).map { .text($0) } ?? .null,
        ])
    }

    private func ruleFromRow(_ stmt: OpaquePointer) -> FAARule? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping rule row with invalid UUID '\(uuidString)'")
            return nil
        }
        let protectedPathPrefix = columnText(stmt, 1)
        guard let doubleStarParentMatching = storedDoubleStarParentMatching(optionalColumnText(stmt, 11), pattern: protectedPathPrefix) else {
            logger.warning("Database: Skipping rule row \(uuidString) with unknown double_star_parent_matching '\(self.columnText(stmt, 11))'")
            return nil
        }
        guard let responsibleProcessChecks = storedResponsibleProcessChecks(optionalColumnText(stmt, 12)) else {
            logger.warning("Database: Skipping rule row \(uuidString) with corrupt responsible_process_checks '\(self.columnText(stmt, 12))'")
            return nil
        }
        return FAARule(
            id: id,
            protectedPathPrefix: protectedPathPrefix,
            allowedProcessPaths: decodeStringArray(columnText(stmt, 2)),
            allowedSignatures: decodeSignatureArray(columnText(stmt, 3)),
            allowedAncestorProcessPaths: decodeStringArray(columnText(stmt, 4)),
            allowedAncestorSignatures: decodeSignatureArray(columnText(stmt, 5)),
            enforceOnWriteOnly: sqlite3_column_int(stmt, 6) != 0,
            requireValidSigning: sqlite3_column_int(stmt, 7) != 0,
            authorizedSignatures: decodeSignatureArray(columnText(stmt, 8)),
            requiresAuthorization: sqlite3_column_int(stmt, 9) != 0,
            authorizationSessionDuration: TimeInterval(sqlite3_column_int64(stmt, 10)),
            doubleStarParentMatching: doubleStarParentMatching,
            responsibleProcessChecks: responsibleProcessChecks
        )
    }

    // MARK: - User Allowlist

    func loadUserAllowlistResult() -> DatabaseLoadResult<AllowlistEntry> {
        let entries = readUserAllowlist()
        return loadResult(.userAllowlist, rows: entries, content: canonicalJSON(entries, id: \.id))
    }

    func saveUserAllowlist(_ entries: [AllowlistEntry]) {
        replace(.userAllowlist, content: canonicalJSON(entries, id: \.id)) { entries.forEach(insertAllowlistEntry) }
    }

    private func readUserAllowlist() -> [AllowlistEntry] {
        var entries: [AllowlistEntry] = []
        query("""
            SELECT id, signing_id, process_path, platform_binary, team_id
            FROM user_allowlist ORDER BY rowid
        """) { stmt in
            if let entry = allowlistEntryFromRow(stmt) {
                entries.append(entry)
            }
        }
        return entries
    }

    private func insertAllowlistEntry(_ entry: AllowlistEntry) {
        execute("""
            INSERT INTO user_allowlist (id, signing_id, process_path, platform_binary, team_id)
            VALUES (?, ?, ?, ?, ?)
        """, bindings: [
            .text(entry.id.uuidString),
            .text(entry.signingID),
            .text(entry.processPath),
            .int(entry.platformBinary ? 1 : 0),
            .text(entry.teamID),
        ])
    }

    private func allowlistEntryFromRow(_ stmt: OpaquePointer) -> AllowlistEntry? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping allowlist row with invalid UUID '\(uuidString)'")
            return nil
        }
        return AllowlistEntry(
            id: id,
            signingID: columnText(stmt, 1),
            processPath: columnText(stmt, 2),
            platformBinary: sqlite3_column_int(stmt, 3) != 0,
            teamID: columnText(stmt, 4)
        )
    }

    // MARK: - User Ancestor Allowlist

    func loadUserAncestorAllowlistResult() -> DatabaseLoadResult<AncestorAllowlistEntry> {
        let entries = readUserAncestorAllowlist()
        return loadResult(.userAncestorAllowlist, rows: entries, content: canonicalJSON(entries, id: \.id))
    }

    func saveUserAncestorAllowlist(_ entries: [AncestorAllowlistEntry]) {
        replace(.userAncestorAllowlist, content: canonicalJSON(entries, id: \.id)) { entries.forEach(insertAncestorAllowlistEntry) }
    }

    private func readUserAncestorAllowlist() -> [AncestorAllowlistEntry] {
        var entries: [AncestorAllowlistEntry] = []
        query("""
            SELECT id, signing_id, process_path, platform_binary, team_id
            FROM user_ancestor_allowlist ORDER BY rowid
        """) { stmt in
            if let entry = ancestorAllowlistEntryFromRow(stmt) {
                entries.append(entry)
            }
        }
        return entries
    }

    private func insertAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) {
        execute("""
            INSERT INTO user_ancestor_allowlist (id, signing_id, process_path, platform_binary, team_id)
            VALUES (?, ?, ?, ?, ?)
        """, bindings: [
            .text(entry.id.uuidString),
            .text(entry.signingID),
            .text(entry.processPath),
            .int(entry.platformBinary ? 1 : 0),
            .text(entry.teamID),
        ])
    }

    private func ancestorAllowlistEntryFromRow(_ stmt: OpaquePointer) -> AncestorAllowlistEntry? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping ancestor allowlist row with invalid UUID '\(uuidString)'")
            return nil
        }
        return AncestorAllowlistEntry(
            id: id,
            signingID: columnText(stmt, 1),
            processPath: columnText(stmt, 2),
            platformBinary: sqlite3_column_int(stmt, 3) != 0,
            teamID: columnText(stmt, 4)
        )
    }

    // MARK: - User Quiet List

    func loadUserQuietListResult() -> DatabaseLoadResult<QuietListEntry> {
        let entries = readUserQuietList()
        return loadResult(.userQuietList, rows: entries, content: canonicalJSON(entries, id: \.id))
    }

    func saveUserQuietList(_ entries: [QuietListEntry]) {
        replace(.userQuietList, content: canonicalJSON(entries, id: \.id)) { entries.forEach(insertQuietListEntry) }
    }

    private func readUserQuietList() -> [QuietListEntry] {
        var entries: [QuietListEntry] = []
        query("""
            SELECT id, signing_id, process_path, platform_binary, team_id
            FROM user_quiet_list ORDER BY rowid
        """) { stmt in
            if let entry = quietListEntryFromRow(stmt) {
                entries.append(entry)
            }
        }
        return entries
    }

    private func insertQuietListEntry(_ entry: QuietListEntry) {
        execute("""
            INSERT INTO user_quiet_list (id, signing_id, process_path, platform_binary, team_id)
            VALUES (?, ?, ?, ?, ?)
        """, bindings: [
            .text(entry.id.uuidString),
            .text(entry.signingID),
            .text(entry.processPath),
            .int(entry.platformBinary ? 1 : 0),
            .text(entry.teamID),
        ])
    }

    private func quietListEntryFromRow(_ stmt: OpaquePointer) -> QuietListEntry? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping quiet list row with invalid UUID '\(uuidString)'")
            return nil
        }
        return QuietListEntry(
            id: id,
            signingID: columnText(stmt, 1),
            processPath: columnText(stmt, 2),
            platformBinary: sqlite3_column_int(stmt, 3) != 0,
            teamID: columnText(stmt, 4)
        )
    }

    // MARK: - User Jail Rules

    func loadUserJailRulesResult() -> DatabaseLoadResult<JailRule> {
        let rules = readUserJailRules()
        return loadResult(.userJailRules, rows: rules, content: canonicalJSON(rules, id: \.id))
    }

    func saveUserJailRules(_ rules: [JailRule]) {
        replace(.userJailRules, content: canonicalJSON(rules, id: \.id)) { rules.forEach(insertJailRule) }
    }

    private func readUserJailRules() -> [JailRule] {
        var rules: [JailRule] = []
        query("""
            SELECT id, name, jailed_signature, allowed_path_prefixes
            FROM user_jail_rules ORDER BY rowid
        """) { stmt in
            if let rule = jailRuleFromRow(stmt) {
                rules.append(rule)
            }
        }
        return rules
    }

    private func insertJailRule(_ rule: JailRule) {
        execute("""
            INSERT INTO user_jail_rules (id, name, jailed_signature, allowed_path_prefixes)
            VALUES (?, ?, ?, ?)
        """, bindings: [
            .text(rule.id.uuidString),
            .text(rule.name),
            .text(encodeSignature(rule.jailedSignature)),
            .text(encodeStringArray(rule.allowedPathPrefixes)),
        ])
    }

    private func jailRuleFromRow(_ stmt: OpaquePointer) -> JailRule? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping jail rule row with invalid UUID '\(uuidString)'")
            return nil
        }
        guard let signature = decodeSignature(columnText(stmt, 2)) else {
            logger.warning("Database: Skipping jail rule row with invalid signature")
            return nil
        }
        return JailRule(
            id: id,
            name: columnText(stmt, 1),
            jailedSignature: signature,
            allowedPathPrefixes: decodeStringArray(columnText(stmt, 3))
        )
    }

    private func encodeSignature(_ sig: ProcessSignature) -> String {
        "\(sig.teamID):\(sig.signingID)"
    }

    private func decodeSignature(_ string: String) -> ProcessSignature? {
        guard let colonIndex = string.firstIndex(of: ":") else { return nil }
        let teamID = String(string[string.startIndex..<colonIndex])
        let signingID = String(string[string.index(after: colonIndex)...])
        return ProcessSignature(teamID: teamID, signingID: signingID)
    }

    // MARK: - User CEL Rules

    func loadUserCELRulesResult() -> DatabaseLoadResult<CELRuleDefinition> {
        let rows = readUserCELRules()
        guard rows.undecodableRowCount == 0 else {
            logger.error("Database: \(rows.undecodableRowCount, privacy: .public) user_cel_rules row(s) do not decode — treating \(rows.decoded.count, privacy: .public) row(s) as suspect")
            return .suspect(rows.decoded)
        }
        return loadResult(.userCELRules, rows: rows.decoded, content: canonicalJSON(rows.decoded, id: \.id))
    }

    func saveUserCELRules(_ rules: [CELRuleDefinition]) {
        replace(.userCELRules, content: canonicalJSON(rules, id: \.id)) { rules.forEach(insertCELRule) }
    }

    /// One transaction: `user_cel_rules` holds the upgraded rows with a new
    /// signature, or the table stays as it was.
    func savePresetCopyUpgrade(_ celRules: [CELRuleDefinition]) -> TransactionOutcome {
        replace(.userCELRules, content: canonicalJSON(celRules, id: \.id)) { celRules.forEach(insertCELRule) }
    }

    private struct StoredCELRuleRows {
        let decoded: [CELRuleDefinition]
        let undecodableRowCount: Int
    }

    private func readUserCELRules() -> StoredCELRuleRows {
        var rules: [CELRuleDefinition] = []
        var undecodableRowCount = 0
        query("SELECT id, definition FROM user_cel_rules ORDER BY rowid") { stmt in
            guard let rule = celRuleFromRow(stmt) else {
                undecodableRowCount += 1
                return
            }
            rules.append(rule)
        }
        return StoredCELRuleRows(decoded: rules, undecodableRowCount: undecodableRowCount)
    }

    private func insertCELRule(_ rule: CELRuleDefinition) {
        execute(
            "INSERT INTO user_cel_rules (id, definition) VALUES (?, ?)",
            bindings: [.text(rule.id.uuidString), .text(encodeCELRuleDefinition(rule))]
        )
    }

    private func celRuleFromRow(_ stmt: OpaquePointer) -> CELRuleDefinition? {
        let rowID = columnText(stmt, 0)
        guard let rule = try? JSONDecoder().decode(CELRuleDefinition.self, from: Data(columnText(stmt, 1).utf8)) else {
            logger.warning("Database: Skipping CEL rule row '\(rowID, privacy: .public)' with a definition that does not decode")
            return nil
        }
        return rule
    }

    private func encodeCELRuleDefinition(_ rule: CELRuleDefinition) -> String {
        guard let encoded = try? JSONEncoder().encode(rule) else {
            fatalError("Database: Failed to JSON-encode CEL rule definition — CELRuleDefinition must always be encodable")
        }
        return String(decoding: encoded, as: UTF8.self)
    }

    // MARK: - Feature Flags

    func loadFeatureFlagsResult() -> DatabaseLoadResult<FeatureFlag> {
        let flags = readFeatureFlags()
        return loadResult(.featureFlags, rows: flags, content: canonicalJSON(flags, id: \.id))
    }

    func saveFeatureFlags(_ flags: [FeatureFlag]) {
        replace(.featureFlags, content: canonicalJSON(flags, id: \.id)) { flags.forEach(insertFeatureFlag) }
    }

    private func readFeatureFlags() -> [FeatureFlag] {
        var flags: [FeatureFlag] = []
        query("SELECT id, name, enabled FROM feature_flags ORDER BY rowid") { stmt in
            if let flag = featureFlagFromRow(stmt) {
                flags.append(flag)
            }
        }
        return flags
    }

    private func insertFeatureFlag(_ flag: FeatureFlag) {
        execute("""
            INSERT INTO feature_flags (id, name, enabled)
            VALUES (?, ?, ?)
        """, bindings: [
            .text(flag.id.uuidString),
            .text(flag.name),
            .int(flag.enabled ? 1 : 0),
        ])
    }

    private func featureFlagFromRow(_ stmt: OpaquePointer) -> FeatureFlag? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping feature flag row with invalid UUID '\(uuidString)'")
            return nil
        }
        return FeatureFlag(
            id: id,
            name: columnText(stmt, 1),
            enabled: sqlite3_column_int(stmt, 2) != 0
        )
    }

    // MARK: - Bundle Updater Signatures

    func loadBundleUpdaterSignaturesResult() -> DatabaseLoadResult<BundleUpdaterSignature> {
        let signatures = readBundleUpdaterSignatures()
        return loadResult(.bundleUpdaterSignatures, rows: signatures, content: canonicalJSON(signatures, id: \.id))
    }

    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) {
        replace(.bundleUpdaterSignatures, content: canonicalJSON(signatures, id: \.id)) { signatures.forEach(insertBundleUpdaterSignature) }
    }

    private func readBundleUpdaterSignatures() -> [BundleUpdaterSignature] {
        var signatures: [BundleUpdaterSignature] = []
        query("SELECT id, team_id, signing_id FROM bundle_updater_signatures ORDER BY rowid") { stmt in
            if let signature = bundleUpdaterSignatureFromRow(stmt) {
                signatures.append(signature)
            }
        }
        return signatures
    }

    private func insertBundleUpdaterSignature(_ signature: BundleUpdaterSignature) {
        execute("""
            INSERT INTO bundle_updater_signatures (id, team_id, signing_id)
            VALUES (?, ?, ?)
        """, bindings: [
            .text(signature.id.uuidString),
            .text(signature.teamID),
            .text(signature.signingID),
        ])
    }

    private func bundleUpdaterSignatureFromRow(_ stmt: OpaquePointer) -> BundleUpdaterSignature? {
        let uuidString = columnText(stmt, 0)
        guard let id = UUID(uuidString: uuidString) else {
            logger.warning("Database: Skipping bundle updater signature row with invalid UUID '\(uuidString)'")
            return nil
        }
        return BundleUpdaterSignature(
            id: id,
            teamID: columnText(stmt, 1),
            signingID: columnText(stmt, 2)
        )
    }

    // MARK: - User disabled baseline allowlist

    func loadUserDisabledBaselineSigningIDsResult() -> DatabaseLoadResult<String> {
        let signingIDs = readUserDisabledBaselineSigningIDs()
        return loadResult(.userDisabledBaselineAllowlist, rows: signingIDs, content: canonicalDisabledBaselineJSON(signingIDs))
    }

    func saveUserDisabledBaselineSigningIDs(_ signingIDs: [String]) {
        replace(.userDisabledBaselineAllowlist, content: canonicalDisabledBaselineJSON(signingIDs)) {
            signingIDs.forEach(insertDisabledBaselineSigningID)
        }
    }

    private func insertDisabledBaselineSigningID(_ signingID: String) {
        execute(
            "INSERT INTO user_disabled_baseline_allowlist (signing_id) VALUES (?)",
            bindings: [.text(signingID)]
        )
    }

    private func readUserDisabledBaselineSigningIDs() -> [String] {
        var signingIDs: [String] = []
        query("SELECT signing_id FROM user_disabled_baseline_allowlist ORDER BY rowid") { stmt in
            signingIDs.append(columnText(stmt, 0))
        }
        return signingIDs
    }

    private func canonicalDisabledBaselineJSON(_ signingIDs: [String]) -> Data {
        guard let encoded = try? JSONEncoder().encode(signingIDs.sorted()) else {
            fatalError("Database: Failed to JSON-encode disabled baseline signing IDs — [String] must always be encodable")
        }
        return encoded
    }

    // MARK: - Signature issue resolution

    func saveSignatureIssueResolution(_ resolution: SignatureIssueResolution) -> TransactionOutcome {
        inTransaction { () throws(SignedWriteFailure) in
            try replaceRows(of: .userRules, with: resolution.userRules, content: { canonicalJSON($0, id: \.id) }, insert: insertRule)
            try replaceRows(of: .userAllowlist, with: resolution.userAllowlist, content: { canonicalJSON($0, id: \.id) }, insert: insertAllowlistEntry)
            try replaceRows(of: .userAncestorAllowlist, with: resolution.userAncestorAllowlist, content: { canonicalJSON($0, id: \.id) }, insert: insertAncestorAllowlistEntry)
            try replaceRows(of: .userQuietList, with: resolution.userQuietList, content: { canonicalJSON($0, id: \.id) }, insert: insertQuietListEntry)
            try replaceRows(of: .userJailRules, with: resolution.userJailRules, content: { canonicalJSON($0, id: \.id) }, insert: insertJailRule)
            try replaceRows(of: .bundleUpdaterSignatures, with: resolution.bundleUpdaterSignatures, content: { canonicalJSON($0, id: \.id) }, insert: insertBundleUpdaterSignature)
            try replaceRows(of: .userDisabledBaselineAllowlist, with: resolution.userDisabledBaselineSigningIDs, content: canonicalDisabledBaselineJSON, insert: insertDisabledBaselineSigningID)
            try replaceRows(of: .featureFlags, with: resolution.featureFlags, content: { canonicalJSON($0, id: \.id) }, insert: insertFeatureFlag)
            try replaceRows(of: .userCELRules, with: resolution.userCELRules, content: { canonicalJSON($0, id: \.id) }, insert: insertCELRule)
        }
    }

    private func replaceRows<Row>(
        of table: SignedTable,
        with replacement: TableReplacement<Row>,
        content: ([Row]) -> Data,
        insert: (Row) -> Void
    ) throws(SignedWriteFailure) {
        switch replacement {
        case .keep:
            return
        case .replace(let rows):
            try replaceRows(of: table, content: content(rows)) { rows.forEach(insert) }
        }
    }

    // MARK: - ACL migration

    /// Captures every signed table whose existing signature verifies under the
    /// current (about-to-be-rotated) key, rotates the signing key so the next
    /// load creates a fresh one bound to opfilter's explicit executable path,
    /// then re-signs every captured table with the new key. Tables whose
    /// signatures don't verify under the old key are left alone — they'll
    /// enter the existing `.suspect` flow on next load.
    private func migrateAclIfNeeded() {
        let recordedVersion: Int
        do {
            recordedVersion = try keyMigration.recordedAclVersion()
        } catch {
            switch error {
            case .ownedByAnotherBuild(let status):
                logger.error("Database: Keychain items belong to another opfilter build (\(status, privacy: .public)) — replacing them")
                takeOverKeychainItemsFromAnotherBuild()
            case .unreadable(let status):
                logger.error("Database: ACL migration skipped — could not read the recorded ACL version (\(status, privacy: .public))")
            }
            return
        }
        guard recordedVersion < keyMigration.currentAclVersion else { return }
        rotateKeyKeepingVerifiableTables()
    }

    /// The keychain items belong to an opfilter build with a different code
    /// signature. Replaces them with items that this build owns. The signed
    /// tables are not re-signed: they load as suspect one time, and the user
    /// approves or rejects them in the GUI, which signs them with the new key.
    /// The signing key goes first, so no signature of the old key verifies
    /// after its epochs are gone. The ACL version item goes last, so a
    /// failure at any step leaves the version of the other build, and the
    /// next start runs the takeover again.
    private func takeOverKeychainItemsFromAnotherBuild() {
        do {
            try keyMigration.removeSigningKey()
            try signatureService.removeAllEpochs()
            try keyMigration.removeAclVersion()
        } catch {
            logger.error("Database: Could not remove the keychain items of another opfilter build (\(String(describing: error), privacy: .public)) — the takeover runs again at next start")
            return
        }

        do {
            try keyMigration.createKeyIfMissing()
        } catch {
            logger.error("Database: Could not create the signing key after the takeover (\(String(describing: error))) — the ACL migration runs at next start")
            return
        }

        keyMigration.recordCurrentAclVersion()
        logger.info("Database: Replaced the keychain items of another opfilter build — the signed tables load as suspect until the user resolves the signature issue")
    }

    private func rotateKeyKeepingVerifiableTables() {
        let captured = captureAllVerifiableTables()

        keyMigration.rotateKey()

        do {
            try keyMigration.createKeyIfMissing()
        } catch {
            logger.error("Database: ACL migration could not create the new signing key (\(String(describing: error))) — the migration runs again at next start")
            return
        }

        let outcome = inTransaction { () throws(SignedWriteFailure) in
            for table in captured {
                try updateSignature(table: table, content: canonicalContent(of: table))
            }
        }
        guard outcome == .committed else {
            logger.error("Database: ACL migration could not re-sign the captured tables — the migration runs again at next start")
            return
        }

        keyMigration.recordCurrentAclVersion()
        logger.info("Database: ACL migration v\(self.keyMigration.currentAclVersion, privacy: .public) complete — re-signed \(captured.count, privacy: .public) table(s) with new key")
    }

    /// Signatures written before the epoch migration cover the content
    /// alone. At v3 migration time the epoch column was just added with
    /// default 0, so the legacy format applies to every row found here.
    private func captureAllVerifiableTables() -> [SignedTable] {
        SignedTable.allCases.filter { table in
            guard let signature = readSignatureRow(table: table)?.signature else { return false }
            return signatureService.legacySignatureValidity(content: canonicalContent(of: table), signature: signature) == .valid
        }
    }

    // MARK: - Signatures

    private enum SignatureCheckResult {
        case verified
        case uninitialized
        case suspect
    }

    private struct SignatureRow {
        let signature: Data
        let epoch: UInt64
    }

    private func readSignatureRow(table: SignedTable) -> SignatureRow? {
        var signatureRow: SignatureRow?
        query("SELECT signature, epoch FROM data_signatures WHERE table_name = ?", bindings: [.text(table.name)]) { stmt in
            guard let blobPtr = sqlite3_column_blob(stmt, 0) else { return }
            let blobLen = sqlite3_column_bytes(stmt, 0)
            signatureRow = SignatureRow(
                signature: Data(bytes: blobPtr, count: Int(blobLen)),
                epoch: UInt64(bitPattern: Int64(sqlite3_column_int64(stmt, 1)))
            )
        }
        return signatureRow
    }

    private func updateSignature(table: SignedTable, content: Data) throws(SignedWriteFailure) {
        let diskEpoch = readSignatureRow(table: table)?.epoch ?? 0
        let seal = try signatureService.seal(table: table.name, content: content, diskEpoch: diskEpoch)
        execute(
            "INSERT OR REPLACE INTO data_signatures (table_name, signature, epoch) VALUES (?, ?, ?)",
            bindings: [.text(table.name), .blob(seal.signature), .int(Int(bitPattern: UInt(seal.epoch)))]
        )
        guard savepointDepth > 0 else {
            signatureService.recordCommittedEpoch(seal.epoch, table: table.name)
            return
        }
        pendingEpochWrites.append((table, seal.epoch))
    }

    private func tableHasRows(_ table: SignedTable) -> Bool {
        var found = false
        query(table.anyRowQuery) { _ in found = true }
        return found
    }

    private func checkSignature(table: SignedTable, content: Data) -> SignatureCheckResult {
        guard let signatureRow = readSignatureRow(table: table) else {
            return unsignedTableResult(table: table, content: content)
        }

        let verdict = signatureService.verdict(
            table: table.name,
            content: content,
            signature: signatureRow.signature,
            diskEpoch: signatureRow.epoch
        )
        switch verdict {
        case .verified:
            return .verified
        case .signatureMismatch:
            logger.error("Database: Signature verification FAILED for \(table.name, privacy: .public)")
            return .suspect
        case .replay(let storedEpoch):
            logger.error("Database: Epoch ratchet mismatch for \(table.name, privacy: .public) — disk=\(signatureRow.epoch, privacy: .public) keychain=\(String(describing: storedEpoch), privacy: .public), treating as suspect (replay)")
            return .suspect
        case .ratchetUnreadable(let storedEpoch):
            logger.error("Database: Epoch ratchet unreadable for \(table.name, privacy: .public) (\(String(describing: storedEpoch), privacy: .public)), treating as suspect")
            return .suspect
        }
    }

    /// A table with no signature row has not been saved yet. The first save
    /// signs it. Migrations seed feature_flags with no signature, so those
    /// exact rows also count as not saved yet. A keychain epoch for the table
    /// shows that a save happened, so a missing signature row is then suspect.
    private func unsignedTableResult(table: SignedTable, content: Data) -> SignatureCheckResult {
        switch signatureService.unsignedTableVerdict(table: table.name) {
        case .signatureRemoved:
            logger.error("Database: No signature for \(table.name, privacy: .public) but the keychain holds an epoch — treating as suspect")
            return .suspect
        case .neverSaved:
            return unsavedTableResult(table: table, content: content)
        }
    }

    private func unsavedTableResult(table: SignedTable, content: Data) -> SignatureCheckResult {
        guard tableHasRows(table) else { return .uninitialized }
        guard content == migrationSeedContent(of: table) else {
            logger.error("Database: No signature for \(table.name, privacy: .public) but table has rows — treating as suspect")
            return .suspect
        }
        return .uninitialized
    }

    private func migrationSeedContent(of table: SignedTable) -> Data? {
        switch table {
        case .featureFlags:
            canonicalJSON(featureFlagsSeededByMigrations, id: \.id)
        case .userRules, .userAllowlist, .userAncestorAllowlist, .userQuietList,
             .userJailRules, .userCELRules, .bundleUpdaterSignatures, .userDisabledBaselineAllowlist:
            nil
        }
    }

    // MARK: - Helpers

    private func columnText(_ stmt: OpaquePointer, _ index: Int32) -> String {
        guard let cStr = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: cStr)
    }

    private func optionalColumnText(_ stmt: OpaquePointer, _ index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL else { return nil }
        return columnText(stmt, index)
    }

    private func encodeStringArray(_ array: [String]) -> String {
        guard let encoded = try? JSONEncoder().encode(array),
              let string = String(data: encoded, encoding: .utf8) else {
            fatalError("Database: Failed to JSON-encode string array — [String] must always be encodable")
        }
        return string
    }

    private func decodeStringArray(_ json: String) -> [String] {
        guard let jsonData = json.data(using: .utf8),
              let array = try? JSONDecoder().decode([String].self, from: jsonData) else {
            logger.warning("Database: Failed to decode string array from corrupt JSON — skipping values")
            return []
        }
        return array
    }

    private func encodeSignatureArray(_ sigs: [ProcessSignature]) -> String {
        guard let encoded = try? JSONEncoder().encode(sigs),
              let string = String(data: encoded, encoding: .utf8) else {
            fatalError("Database: Failed to JSON-encode signature array — [ProcessSignature] must always be encodable")
        }
        return string
    }

    private func decodeSignatureArray(_ json: String) -> [ProcessSignature] {
        guard let jsonData = json.data(using: .utf8),
              let array = try? JSONDecoder().decode([ProcessSignature].self, from: jsonData) else {
            logger.warning("Database: Failed to decode signature array from corrupt JSON — skipping values")
            return []
        }
        return array
    }

    private func canonicalJSON<Row: Encodable>(_ rows: [Row], id: KeyPath<Row, UUID>) -> Data {
        let sorted = rows.sorted { $0[keyPath: id].uuidString < $1[keyPath: id].uuidString }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let encoded = try? encoder.encode(sorted) else {
            fatalError("Database: Failed to JSON-encode \(Row.self) rows for signature — they must always be encodable")
        }
        return encoded
    }
}

// MARK: - PolicyDatabaseProtocol conformance

extension Database: PolicyDatabaseProtocol {}
