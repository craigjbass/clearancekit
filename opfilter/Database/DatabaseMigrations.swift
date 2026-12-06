//
//  DatabaseMigrations.swift
//  opfilter
//
//  Schema migration definitions. Each migration runs exactly once, tracked by
//  the schema_migrations table. Add new migrations to the end of allMigrations.
//

import Foundation
import os
import SQLite3

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "database-migrations")

// MARK: - Migration infrastructure

struct Migration {
    let version: Int
    let name: String
    let up: (Database) -> Void
}

/// The one table that exists before any migration runs, because it records
/// which migrations have run.
func createSchemaMigrationsTable(_ db: Database) {
    db.execute("""
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )
    """)
}

let allMigrations: [Migration] = [
    Migration(version: 1, name: "Create tables", up: migration001CreateTables),
    Migration(version: 2, name: "Replace separate team/signing ID columns with combined signatures", up: migration002CombineSignatures),
    Migration(version: 3, name: "Create user ancestor allowlist table", up: migration003CreateAncestorAllowlist),
    Migration(version: 4, name: "Create user jail rules table", up: migration004CreateJailRules),
    Migration(version: 5, name: "Create feature flags table", up: migration005CreateFeatureFlags),
    Migration(version: 6, name: "Add enforce_on_write_only column to user_rules", up: migration006AddEnforceOnWriteOnlyColumn),
    Migration(version: 7, name: "Add require_valid_signing and authorization columns to user_rules", up: migration007AddAuthorizationColumns),
    Migration(version: 8, name: "Add bundle_updater_signatures table", up: migration008AddBundleUpdaterSignatures),
    Migration(version: 9, name: "Seed bundle_protection_enabled feature flag", up: migration009SeedBundleProtectionFlag),
    Migration(version: 10, name: "Seed advanced_mode_enabled feature flag", up: migration010SeedAdvancedModeFlag),
    Migration(version: 11, name: "Add epoch column to data_signatures for replay protection", up: migration011AddEpochColumn),
    Migration(version: 12, name: "Add double_star_parent_matching column to user_rules", up: migration012AddDoubleStarParentMatchingColumn),
    Migration(version: 13, name: "Create user quiet list table", up: migration013CreateQuietList),
    Migration(version: 14, name: "Add responsible_process_checks column to user_rules", up: migration014AddResponsibleProcessChecksColumn),
    Migration(version: 15, name: "Create user disabled baseline allowlist table", up: migration015CreateUserDisabledBaselineAllowlist),
    Migration(version: 16, name: "Seed cel_shadow_mode_enabled feature flag", up: migration016SeedCELShadowModeFlag),
]

/// The rows that migrations 005, 009, 010 and 016 insert into feature_flags. The
/// migrations write no signature, so Database accepts an unsigned
/// feature_flags table only when it holds exactly these rows. These values
/// are also the defaults that PolicyRepository uses for a suspect table.
let featureFlagsSeededByMigrations: [FeatureFlag] = [
    FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: false),
    FeatureFlag(id: FeatureFlagID.bundleProtectionEnabled, name: "bundle_protection_enabled", enabled: true),
    FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: false),
    FeatureFlag(id: FeatureFlagID.celShadowModeEnabled, name: "cel_shadow_mode_enabled", enabled: false),
]

// MARK: - Migration 001: Create tables

private func migration001CreateTables(_ db: Database) {
    db.execute("""
        CREATE TABLE user_rules (
            id TEXT PRIMARY KEY,
            protected_path_prefix TEXT NOT NULL,
            allowed_process_paths TEXT NOT NULL DEFAULT '[]',
            allowed_team_ids TEXT NOT NULL DEFAULT '[]',
            allowed_signing_ids TEXT NOT NULL DEFAULT '[]',
            allowed_ancestor_process_paths TEXT NOT NULL DEFAULT '[]',
            allowed_ancestor_team_ids TEXT NOT NULL DEFAULT '[]',
            allowed_ancestor_signing_ids TEXT NOT NULL DEFAULT '[]'
        )
    """)

    db.execute("""
        CREATE TABLE user_allowlist (
            id TEXT PRIMARY KEY,
            signing_id TEXT NOT NULL DEFAULT '',
            process_path TEXT NOT NULL DEFAULT '',
            platform_binary INTEGER NOT NULL DEFAULT 0,
            team_id TEXT NOT NULL DEFAULT ''
        )
    """)

    db.execute("""
        CREATE TABLE data_signatures (
            table_name TEXT PRIMARY KEY,
            signature BLOB NOT NULL
        )
    """)

    reportIgnoredLegacyJSONFiles(db)
}

// MARK: - Migration 002: Replace separate team/signing ID columns with combined signatures

private func migration002CombineSignatures(_ db: Database) {
    db.execute("""
        CREATE TABLE user_rules_new (
            id TEXT PRIMARY KEY,
            protected_path_prefix TEXT NOT NULL,
            allowed_process_paths TEXT NOT NULL DEFAULT '[]',
            allowed_signatures TEXT NOT NULL DEFAULT '[]',
            allowed_ancestor_process_paths TEXT NOT NULL DEFAULT '[]',
            allowed_ancestor_signatures TEXT NOT NULL DEFAULT '[]'
        )
    """)

    struct OldRule {
        let id: String
        let pathPrefix: String
        let processPaths: String
        let teamIDs: [String]
        let signingIDs: [String]
        let ancestorPaths: String
        let ancestorTeamIDs: [String]
        let ancestorSigningIDs: [String]
    }

    var oldRules: [OldRule] = []
    db.query("""
        SELECT id, protected_path_prefix,
               allowed_process_paths, allowed_team_ids, allowed_signing_ids,
               allowed_ancestor_process_paths, allowed_ancestor_team_ids, allowed_ancestor_signing_ids
        FROM user_rules
    """) { stmt in
        func col(_ i: Int32) -> String {
            guard let cStr = sqlite3_column_text(stmt, i) else { return "[]" }
            return String(cString: cStr)
        }
        oldRules.append(OldRule(
            id: col(0),
            pathPrefix: col(1),
            processPaths: col(2),
            teamIDs: decodeJSONStringArray(col(3)),
            signingIDs: decodeJSONStringArray(col(4)),
            ancestorPaths: col(5),
            ancestorTeamIDs: decodeJSONStringArray(col(6)),
            ancestorSigningIDs: decodeJSONStringArray(col(7))
        ))
    }

    for rule in oldRules {
        let sigs = crossProductSignatures(teamIDs: rule.teamIDs, signingIDs: rule.signingIDs)
        let ancestorSigs = crossProductSignatures(teamIDs: rule.ancestorTeamIDs, signingIDs: rule.ancestorSigningIDs)
        db.execute("""
            INSERT INTO user_rules_new
                (id, protected_path_prefix, allowed_process_paths, allowed_signatures,
                 allowed_ancestor_process_paths, allowed_ancestor_signatures)
            VALUES (?, ?, ?, ?, ?, ?)
        """, bindings: [
            .text(rule.id),
            .text(rule.pathPrefix),
            .text(rule.processPaths),
            .text(encodeJSONStringArray(sigs)),
            .text(rule.ancestorPaths),
            .text(encodeJSONStringArray(ancestorSigs)),
        ])
    }

    db.execute("DROP TABLE user_rules")
    db.execute("ALTER TABLE user_rules_new RENAME TO user_rules")
    db.execute("DELETE FROM data_signatures WHERE table_name = 'user_rules'")
    logger.info("Migration 002: Migrated \(oldRules.count, privacy: .public) rule(s) to combined signatures schema")
}

private func crossProductSignatures(teamIDs: [String], signingIDs: [String]) -> [String] {
    guard !teamIDs.isEmpty else { return [] }
    guard !signingIDs.isEmpty else { return teamIDs.map { "\($0):*" } }
    return teamIDs.flatMap { teamID in signingIDs.map { "\(teamID):\($0)" } }
}

private func decodeJSONStringArray(_ json: String) -> [String] {
    (try? JSONDecoder().decode([String].self, from: Data(json.utf8))) ?? []
}

private func encodeJSONStringArray(_ array: [String]) -> String {
    guard let encoded = try? JSONEncoder().encode(array),
          let string = String(data: encoded, encoding: .utf8) else {
        fatalError("DatabaseMigrations: Failed to JSON-encode string array — [String] must always be encodable")
    }
    return string
}

// MARK: - Migration 003: Create user ancestor allowlist table

private func migration003CreateAncestorAllowlist(_ db: Database) {
    db.execute("""
        CREATE TABLE user_ancestor_allowlist (
            id TEXT PRIMARY KEY,
            signing_id TEXT NOT NULL DEFAULT '',
            process_path TEXT NOT NULL DEFAULT '',
            platform_binary INTEGER NOT NULL DEFAULT 0,
            team_id TEXT NOT NULL DEFAULT ''
        )
    """)
    logger.info("Migration 003: Created user_ancestor_allowlist table")
}

// MARK: - Legacy JSON files

/// Migration 001 no longer imports the pre-database JSON files. The import
/// wrote rows through the current Database code, which writes columns that a
/// later migration adds, so opfilter stopped at every start on such an
/// install. An install that still has these files starts with empty user
/// tables.
private func reportIgnoredLegacyJSONFiles(_ db: Database) {
    for name in ["user-policy.json", "global-allowlist.json"] {
        let url = db.directory.appendingPathComponent(name)
        guard FileManager.default.fileExists(atPath: url.path) else { continue }
        logger.warning("Migration 001: Ignoring legacy \(name, privacy: .public) — import from the pre-database format is no longer supported")
    }
}

// MARK: - Migration 004: Create user jail rules table

private func migration004CreateJailRules(_ db: Database) {
    db.execute("""
        CREATE TABLE user_jail_rules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            jailed_signature TEXT NOT NULL,
            allowed_path_prefixes TEXT NOT NULL DEFAULT '[]'
        )
    """)
    logger.info("Migration 004: Created user_jail_rules table")
}

// MARK: - Migration 005: Create feature flags table

private func migration005CreateFeatureFlags(_ db: Database) {
    db.execute("""
        CREATE TABLE feature_flags (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0
        )
    """)
    db.execute(
        "INSERT INTO feature_flags (id, name, enabled) VALUES (?, ?, ?)",
        bindings: [
            .text(FeatureFlagID.mcpServerEnabled.uuidString),
            .text("mcp_server_enabled"),
            .int(0),
        ]
    )
    logger.info("Migration 005: Created feature_flags table with mcp_server_enabled=false")
}

// MARK: - Migration 006: Add enforce_on_write_only column to user_rules
//
// Adds the column with DEFAULT 0 so existing rows materialise as
// enforceOnWriteOnly = false. The data_signatures row for user_rules is
// intentionally left intact: FAARule.encode(to:) omits enforceOnWriteOnly
// when false, so the canonical JSON for every existing rule is byte-
// identical to what the previous build signed and the existing signature
// still verifies on first launch after upgrade.

private func migration006AddEnforceOnWriteOnlyColumn(_ db: Database) {
    db.execute("ALTER TABLE user_rules ADD COLUMN enforce_on_write_only INTEGER NOT NULL DEFAULT 0")
    logger.info("Migration 006: Added enforce_on_write_only column to user_rules")
}

// MARK: - Migration 007: Add require_valid_signing and authorization columns to user_rules
//
// Adds columns with defaults matching FAARule field defaults. FAARule.encode(to:)
// omits each field when at its default, so existing signatures remain valid after
// upgrade — the canonical JSON for any rule whose new fields are at their defaults
// is byte-identical to what the previous build signed.
//
// Note: require_valid_signing was previously parsed from JSON but never persisted,
// causing a signature mismatch on restart for any rule where it was set to true.
// This migration fixes that going forward; affected users see one final suspect
// dialog, after which re-saving corrects the stored signature.

private func migration007AddAuthorizationColumns(_ db: Database) {
    db.execute("ALTER TABLE user_rules ADD COLUMN require_valid_signing INTEGER NOT NULL DEFAULT 0")
    db.execute("ALTER TABLE user_rules ADD COLUMN authorized_signatures TEXT NOT NULL DEFAULT '[]'")
    db.execute("ALTER TABLE user_rules ADD COLUMN requires_authorization INTEGER NOT NULL DEFAULT 0")
    db.execute("ALTER TABLE user_rules ADD COLUMN authorization_session_duration INTEGER NOT NULL DEFAULT 300")
    logger.info("Migration 007: Added require_valid_signing and authorization columns to user_rules")
}

// MARK: - Migration 008: Add bundle_updater_signatures table

private func migration008AddBundleUpdaterSignatures(_ db: Database) {
    db.execute("""
        CREATE TABLE bundle_updater_signatures (
            id TEXT PRIMARY KEY,
            team_id TEXT NOT NULL,
            signing_id TEXT NOT NULL
        )
    """)
    logger.info("Migration 008: Created bundle_updater_signatures table")
}

// MARK: - Migration 009: Seed bundle_protection_enabled feature flag

private func migration009SeedBundleProtectionFlag(_ db: Database) {
    db.execute(
        "INSERT INTO feature_flags (id, name, enabled) VALUES (?, ?, ?)",
        bindings: [
            .text(FeatureFlagID.bundleProtectionEnabled.uuidString),
            .text("bundle_protection_enabled"),
            .int(1),
        ]
    )
    logger.info("Migration 009: Seeded bundle_protection_enabled=true")
}

// MARK: - Migration 010: Seed advanced_mode_enabled feature flag

private func migration010SeedAdvancedModeFlag(_ db: Database) {
    db.execute(
        "INSERT INTO feature_flags (id, name, enabled) VALUES (?, ?, ?)",
        bindings: [
            .text(FeatureFlagID.advancedModeEnabled.uuidString),
            .text("advanced_mode_enabled"),
            .int(0),
        ]
    )
    logger.info("Migration 010: Seeded advanced_mode_enabled=false")
}

// MARK: - Migration 011: Add epoch column to data_signatures
//
// Existing signature rows were produced over `content` only, with no epoch
// binding. The new ALTER defaults epoch to 0 so those rows continue to load
// via the legacy-verify fallback in Database.checkSignature; the very next
// save bumps the epoch and re-signs over `content || epoch`.

private func migration011AddEpochColumn(_ db: Database) {
    db.execute("ALTER TABLE data_signatures ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0")
    logger.info("Migration 011: Added epoch column to data_signatures (legacy signatures remain valid at epoch=0)")
}

// MARK: - Migration 012: Add double_star_parent_matching column to user_rules
//
// The column is nullable with no default. Existing rows read back as NULL,
// which storedDoubleStarParentMatching maps to the implied value, so
// FAARule.encode(to:) omits the field and the existing user_rules
// signature still verifies on first launch after upgrade.
//
// The ALTER is skipped when the column exists, because pre-release builds of
// the GHSA-p33j and GHSA-f875 fix branches both used version 12, so a test
// database may have run this ALTER under a different version number.

private func migration012AddDoubleStarParentMatchingColumn(_ db: Database) {
    var columnAlreadyExists = false
    db.query("PRAGMA table_info(user_rules)") { stmt in
        guard let namePointer = sqlite3_column_text(stmt, 1) else { return }
        if String(cString: namePointer) == "double_star_parent_matching" {
            columnAlreadyExists = true
        }
    }
    guard !columnAlreadyExists else {
        logger.info("Migration 012: double_star_parent_matching column already present on user_rules, skipping ALTER")
        return
    }
    db.execute("ALTER TABLE user_rules ADD COLUMN double_star_parent_matching TEXT")
    logger.info("Migration 012: Added double_star_parent_matching column to user_rules")
}

// MARK: - Migration 013: Create user quiet list table

private func migration013CreateQuietList(_ db: Database) {
    db.execute("""
        CREATE TABLE IF NOT EXISTS user_quiet_list (
            id TEXT PRIMARY KEY,
            signing_id TEXT NOT NULL DEFAULT '',
            process_path TEXT NOT NULL DEFAULT '',
            platform_binary INTEGER NOT NULL DEFAULT 0,
            team_id TEXT NOT NULL DEFAULT ''
        )
    """)
    logger.info("Migration 013: Created user_quiet_list table")
}

// MARK: - Migration 014: Add responsible_process_checks column to user_rules
//
// The column is nullable with no default. Existing rows read back as NULL,
// which storedResponsibleProcessChecks maps to the default list, so
// FAARule.encode(to:) omits the field and the existing user_rules
// signature still verifies on first launch after upgrade.

private func migration014AddResponsibleProcessChecksColumn(_ db: Database) {
    var columnAlreadyExists = false
    db.query("PRAGMA table_info(user_rules)") { stmt in
        guard let namePointer = sqlite3_column_text(stmt, 1) else { return }
        if String(cString: namePointer) == "responsible_process_checks" {
            columnAlreadyExists = true
        }
    }
    guard !columnAlreadyExists else {
        logger.info("Migration 014: responsible_process_checks column already present on user_rules, skipping ALTER")
        return
    }
    db.execute("ALTER TABLE user_rules ADD COLUMN responsible_process_checks TEXT")
    logger.info("Migration 014: Added responsible_process_checks column to user_rules")
}

// MARK: - Migration 015: Create user disabled baseline allowlist table

private func migration015CreateUserDisabledBaselineAllowlist(_ db: Database) {
    db.execute("""
        CREATE TABLE IF NOT EXISTS user_disabled_baseline_allowlist (
            signing_id TEXT PRIMARY KEY
        )
    """)
    logger.info("Migration 015: Created user_disabled_baseline_allowlist table")
}

// MARK: - Migration 016: Seed cel_shadow_mode_enabled feature flag

private func migration016SeedCELShadowModeFlag(_ db: Database) {
    db.execute(
        "INSERT INTO feature_flags (id, name, enabled) VALUES (?, ?, ?)",
        bindings: [
            .text(FeatureFlagID.celShadowModeEnabled.uuidString),
            .text("cel_shadow_mode_enabled"),
            .int(0),
        ]
    )
    logger.info("Migration 016: Seeded cel_shadow_mode_enabled=false")
}
