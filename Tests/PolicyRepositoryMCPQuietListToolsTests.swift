//
//  PolicyRepositoryMCPQuietListToolsTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - FakeFeatureFlagDatabase

/// Stores feature flags and signature issue resolutions only. The quiet list
/// tools access lives in the feature flag table, so a save to any other
/// table is a test failure.
private final class FakeFeatureFlagDatabase: PolicyDatabaseProtocol {
    var featureFlagsResult: DatabaseLoadResult<FeatureFlag> = .ok([])
    private(set) var savedFeatureFlags: [FeatureFlag] = []
    private(set) var savedResolutions: [SignatureIssueResolution] = []

    func loadFeatureFlagsResult() -> DatabaseLoadResult<FeatureFlag> { featureFlagsResult }
    func saveFeatureFlags(_ flags: [FeatureFlag]) { savedFeatureFlags = flags }

    func loadUserRulesResult() -> DatabaseLoadResult<FAARule> { .ok([]) }
    func loadUserAllowlistResult() -> DatabaseLoadResult<AllowlistEntry> { .ok([]) }
    func loadUserAncestorAllowlistResult() -> DatabaseLoadResult<AncestorAllowlistEntry> { .ok([]) }
    func loadUserQuietListResult() -> DatabaseLoadResult<QuietListEntry> { .ok([]) }
    func loadUserJailRulesResult() -> DatabaseLoadResult<JailRule> { .ok([]) }
    func loadUserCELRulesResult() -> DatabaseLoadResult<CELRuleDefinition> { .ok([]) }
    func loadBundleUpdaterSignaturesResult() -> DatabaseLoadResult<BundleUpdaterSignature> { .ok([]) }
    func loadUserDisabledBaselineSigningIDsResult() -> DatabaseLoadResult<String> { .ok([]) }

    func saveUserRuleMigration(_ celRules: [CELRuleDefinition]) -> TransactionOutcome { recordUnexpectedSave("user rule migration"); return .committed }
    func savePresetCopyUpgrade(_ celRules: [CELRuleDefinition]) -> TransactionOutcome { recordUnexpectedSave("preset copy upgrade"); return .committed }
    func saveUserAllowlist(_ entries: [AllowlistEntry]) { recordUnexpectedSave("user_allowlist") }
    func saveUserAncestorAllowlist(_ entries: [AncestorAllowlistEntry]) { recordUnexpectedSave("user_ancestor_allowlist") }
    func saveUserQuietList(_ entries: [QuietListEntry]) { recordUnexpectedSave("user_quiet_list") }
    func saveUserJailRules(_ rules: [JailRule]) { recordUnexpectedSave("user_jail_rules") }
    func saveUserCELRules(_ rules: [CELRuleDefinition]) { recordUnexpectedSave("user_cel_rules") }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) { recordUnexpectedSave("bundle_updater_signatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: [String]) { recordUnexpectedSave("user_disabled_baseline_allowlist") }
    func saveSignatureIssueResolution(_ resolution: SignatureIssueResolution) -> TransactionOutcome { savedResolutions.append(resolution); return .committed }

    private func recordUnexpectedSave(_ table: String) {
        Issue.record("FakeFeatureFlagDatabase: unexpected save to \(table)")
    }
}

// MARK: - Helpers

private let existingAdvancedModeFlag = FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: true)

private struct FeatureFlagChange {
    let repository: PolicyRepository
    let savedFlags: [FeatureFlag]
}

private func changeFeatureFlag(by change: (PolicyRepository) -> Void) -> FeatureFlagChange {
    let db = FakeFeatureFlagDatabase()
    db.featureFlagsResult = .ok([existingAdvancedModeFlag])
    let repository = PolicyRepository(database: db)
    change(repository)
    return FeatureFlagChange(repository: repository, savedFlags: db.savedFeatureFlags)
}

// MARK: - MCP quiet list tools

@Suite("PolicyRepository MCP quiet list tools")
struct PolicyRepositoryMCPQuietListToolsTests {
    private let quietListToolsFlagID = FeatureFlagID.mcpQuietListToolsEnabled

    @Test("the quiet list tools are disabled when the database has no flag")
    func disabledWithoutFlag() {
        let repo = PolicyRepository(database: FakeFeatureFlagDatabase())

        #expect(repo.mcpQuietListToolsAccess == .disabled)
    }

    @Test("an enabled flag enables the quiet list tools")
    func enabledFlagLoadsEnabled() {
        let db = FakeFeatureFlagDatabase()
        db.featureFlagsResult = .ok([FeatureFlag(id: quietListToolsFlagID, name: "mcp_quiet_list_tools_enabled", enabled: true)])

        let repo = PolicyRepository(database: db)

        #expect(repo.mcpQuietListToolsAccess == .enabled)
    }

    @Test("a suspect feature flag table keeps the quiet list tools disabled")
    func suspectFlagsKeepDisabled() {
        let db = FakeFeatureFlagDatabase()
        db.featureFlagsResult = .suspect([FeatureFlag(id: quietListToolsFlagID, name: "mcp_quiet_list_tools_enabled", enabled: true)])

        let repo = PolicyRepository(database: db)

        #expect(repo.mcpQuietListToolsAccess == .disabled)
    }

    @Test("approving a suspect feature flag table enables the quiet list tools from the approved flag")
    func approvingSuspectFlagsEnablesFromApprovedFlag() {
        let suspectFlag = FeatureFlag(id: quietListToolsFlagID, name: "mcp_quiet_list_tools_enabled", enabled: true)
        let db = FakeFeatureFlagDatabase()
        db.featureFlagsResult = .suspect([suspectFlag])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.approve)

        #expect(db.savedResolutions.first?.featureFlags == .replace([suspectFlag]))
        #expect(repo.mcpQuietListToolsAccess == .enabled)
        #expect(String(data: repo.encodedMCPQuietListToolsAccess() as Data, encoding: .utf8) == #""enabled""#)
    }

    @Test("rejecting a suspect feature flag table keeps the quiet list tools disabled")
    func rejectingSuspectFlagsKeepsDisabled() {
        let db = FakeFeatureFlagDatabase()
        db.featureFlagsResult = .suspect([FeatureFlag(id: quietListToolsFlagID, name: "mcp_quiet_list_tools_enabled", enabled: true)])
        let repo = PolicyRepository(database: db)

        repo.resolveSignatureIssue(.reject)

        #expect(db.savedResolutions.first?.featureFlags == .replace([]))
        #expect(repo.mcpQuietListToolsAccess == .disabled)
    }

    @Test("setting the access saves the flag with the other flags")
    func setAccessSavesFlag() {
        let change = changeFeatureFlag { $0.setMCPQuietListToolsAccess(.enabled) }

        #expect(change.savedFlags == [
            existingAdvancedModeFlag,
            FeatureFlag(id: quietListToolsFlagID, name: "mcp_quiet_list_tools_enabled", enabled: true),
        ])
        #expect(change.repository.mcpQuietListToolsAccess == .enabled)
    }

    @Test("setting the access twice keeps one flag")
    func setAccessTwiceKeepsOneFlag() {
        let db = FakeFeatureFlagDatabase()
        let repo = PolicyRepository(database: db)

        repo.setMCPQuietListToolsAccess(.enabled)
        repo.setMCPQuietListToolsAccess(.disabled)

        #expect(db.savedFeatureFlags == [
            FeatureFlag(id: quietListToolsFlagID, name: "mcp_quiet_list_tools_enabled", enabled: false),
        ])
        #expect(repo.mcpQuietListToolsAccess == .disabled)
    }

    @Test("the encoded access is the JSON string of the access")
    func encodedAccess() {
        let repo = PolicyRepository(database: FakeFeatureFlagDatabase())
        repo.setMCPQuietListToolsAccess(.enabled)

        #expect(String(data: repo.encodedMCPQuietListToolsAccess() as Data, encoding: .utf8) == #""enabled""#)
    }
}
