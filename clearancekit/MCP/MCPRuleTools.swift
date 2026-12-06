//
//  MCPRuleTools.swift
//  clearancekit
//
//  The MCP tools that read and change FAA rules: list_rules, add_rule,
//  update_rule and remove_rule.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runRuleTool(_ tool: MCPRuleToolName, arguments: MCPArguments) async throws -> JSONValue {
        switch tool {
        case .listRules:  return listRules()
        case .addRule:    return try await addRule(arguments)
        case .updateRule: return try await updateRule(arguments)
        case .removeRule: return try await removeRule(arguments)
        }
    }

    func ruleToolDefinition(for tool: MCPRuleToolName) -> JSONValue {
        switch tool {
        case .listRules:
            return MCPToolDefinition.json(
                name: .rules(.listRules),
                description: "List all active FAA rules: baseline (built-in), managed (MDM), and user rules.",
                parameters: [:]
            )
        case .addRule:
            return MCPToolDefinition.json(
                name: .rules(.addRule),
                description: "Add a new user FAA rule. Requires Touch ID. Pass allowed_signatures: [] to create a blank discovery rule — ClearanceKit will deny and log all access, letting you collect signing IDs via list_events.",
                parameters: [
                    "protected_path_prefix":  (type: "string",  description: "Path to protect (e.g. /Users/*/Library/Mail)", required: true),
                    "allowed_signatures":     (type: "array",   description: "Allowed signing IDs as [\"teamID:signingID\"]. Apple binaries: \"apple:com.apple.Foo\". Omit for an empty list.", required: false),
                    "enforce_on_write_only":  (type: "boolean", description: "When true, the rule only enforces on writes (rename/unlink/link/create/truncate/copyfile/exchangedata/clone, plus opens with FWRITE/O_APPEND/O_TRUNC). Reads from any process pass through. Defaults to false.", required: false),
                    "double_star_parent_matching": (type: "string", description: "Only for patterns with a ** component. \"all_nested_directories\" (default): a rename, clone or copy of any directory that can hold a protected path needs this rule's permission. \"stop_at_double_star\": compatibility mode. Directories below ** can be moved or copied without this rule's permission, so protected files can be moved out of the protected location.", required: false),
                    "responsible_process_checks": (type: "array", description: responsibleProcessChecksParameterDescription(omittedMeans: "the default list: com.apple.WebKit.Networking, com.apple.WebKit.WebContent, com.apple.WebKit.GPU, com.apple.WebKit.WebContent.CaptivePortal, com.apple.WebKit.WebContent.Development and com.apple.WebKit.WebContent.EnhancedSecurity"), required: false),
                    "id":                     (type: "string",  description: "Optional deterministic UUID (from APP_PROTECTIONS_PLAN.md allocation)", required: false),
                    "acknowledge_allow_risk": (type: "boolean", description: Self.allowRiskParameterDescription, required: false)
                ]
            )
        case .updateRule:
            return MCPToolDefinition.json(
                name: .rules(.updateRule),
                description: "Replace the allowed_signatures list on an existing user rule. Requires Touch ID. allowed_signatures is required: pass the complete list, including the entries to keep. enforce_on_write_only, double_star_parent_matching and responsible_process_checks are preserved from the existing rule when omitted.",
                parameters: [
                    "id":                     (type: "string",  description: "UUID of the user rule to update", required: true),
                    "allowed_signatures":     (type: "array",   description: "Complete new list of signatures as [\"teamID:signingID\"]", required: true),
                    "enforce_on_write_only":  (type: "boolean", description: "Optional override of the rule's write-only enforcement flag. Omit to preserve the current value.", required: false),
                    "double_star_parent_matching": (type: "string", description: "Optional: \"all_nested_directories\" or \"stop_at_double_star\" (compatibility mode, directories below ** can be moved or copied without this rule's permission). Omit to preserve the current value.", required: false),
                    "responsible_process_checks": (type: "array", description: responsibleProcessChecksParameterDescription(omittedMeans: "the current value of the rule"), required: false),
                    "acknowledge_allow_risk": (type: "boolean", description: Self.allowRiskParameterDescription, required: false)
                ]
            )
        case .removeRule:
            return MCPToolDefinition.json(
                name: .rules(.removeRule),
                description: "Remove a user FAA rule by ID. Requires Touch ID.",
                parameters: [
                    "id": (type: "string", description: "UUID of the user rule to remove", required: true)
                ]
            )
        }
    }

    // MARK: - list_rules

    @MainActor
    private func listRules() -> JSONValue {
        let store = policyStore
        var lines: [String] = []
        if !store.baselineRules.isEmpty {
            lines.append("=== Baseline Rules (\(store.baselineRules.count)) ===")
            store.baselineRules.forEach { lines.append(formatRule($0)) }
        }
        if !store.managedRules.isEmpty {
            lines.append("\n=== Managed Rules (\(store.managedRules.count)) ===")
            store.managedRules.forEach { lines.append(formatRule($0)) }
        }
        if !store.userRules.isEmpty {
            lines.append("\n=== User Rules (\(store.userRules.count)) ===")
            store.userRules.forEach { lines.append(formatRule($0)) }
        }
        return MCPToolResult.text(lines.isEmpty ? "No rules found." : lines.joined(separator: "\n"))
    }

    // MARK: - add_rule

    @MainActor
    private func addRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let rule = try mcpRuleToAdd(arguments)
        try await policyStore.add(rule)
        var lines = ["Rule added:", "  ID: \(rule.id.uuidString)", "  Path: \(rule.protectedPathPrefix)"]
        if !rule.allowedSignatures.isEmpty { lines.append("  Signatures: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))") }
        if rule.enforceOnWriteOnly { lines.append("  Enforcement: writes only") }
        lines.append(contentsOf: doubleStarParentMatchingLines(for: rule))
        lines.append(contentsOf: responsibleProcessChecksLines(for: rule))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - update_rule

    @MainActor
    private func updateRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let updated = try mcpRuleToUpdate(arguments, userRules: policyStore.userRules)
        switch try await policyStore.update(updated) {
        case .updated:
            break
        case .ruleNotFound:
            throw MCPToolFailure.userRuleNotFound(updated.id)
        }
        var lines = [
            "Rule updated:",
            "  ID: \(updated.id.uuidString)",
            "  Path: \(updated.protectedPathPrefix)",
            "  Signatures: \(updated.allowedSignatures.map(\.description).joined(separator: ", "))",
        ]
        if updated.enforceOnWriteOnly { lines.append("  Enforcement: writes only") }
        lines.append(contentsOf: doubleStarParentMatchingLines(for: updated))
        lines.append(contentsOf: responsibleProcessChecksLines(for: updated))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - remove_rule

    @MainActor
    private func removeRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let rule = try mcpRuleToRemove(arguments, userRules: policyStore.userRules)
        try await policyStore.remove(rule)
        return MCPToolResult.text("Rule removed: \(rule.id.uuidString) (\(rule.protectedPathPrefix))")
    }

    // MARK: - Rule helpers

    private func doubleStarParentMatchingLines(for rule: FAARule) -> [String] {
        guard patternContainsDoubleStarComponent(rule.protectedPathPrefix) else { return [] }
        guard rule.usesDoubleStarCompatibilityMode else { return ["  Parent directories: all nested directories"] }
        return [
            "  Parent directories: stop at ** (compatibility mode)",
            "  Warning: \(DoubleStarCompatibilityCopy.warning)",
        ]
    }

    private func responsibleProcessChecksLines(for rule: FAARule) -> [String] {
        guard rule.responsibleProcessChecks != defaultResponsibleProcessChecks else { return [] }
        guard !rule.responsibleProcessChecks.isEmpty else { return ["  Responsible process checks: none"] }
        return ["  Responsible process checks: \(rule.responsibleProcessChecks.map(\.description).joined(separator: ", "))"]
    }

    private func responsibleProcessChecksParameterDescription(omittedMeans: String) -> String {
        "Signatures as [\"teamID:signingID\"]. A process that matches an entry is checked against this rule as its responsible process, not as itself. Pass [] to check every process as itself. Wildcard entries (\"*\" as team ID or signing ID) are refused. An entry outside the default list needs acknowledge_allow_risk. Omit for \(omittedMeans)."
    }

    private static let allowRiskParameterDescription = "Set to true only when the user accepts the risk of this rule. The risk is a Spotlight indexer (com.apple.mdworker, com.apple.mdworker_shared, com.apple.mds, com.apple.mdsync, or a wildcard that covers them), which lets any account read the protected files with mdimport, or a WebKit service (com.apple.WebKit.Networking, com.apple.WebKit.WebContent, com.apple.WebKit.GPU and the com.apple.WebKit.WebContent variants) allowed without a responsible process check, which lets any app that shows web content read the protected files, or a responsible_process_checks entry outside the default list, which lets any process that the responsible app starts use this rule's access. Without this flag such a rule is refused and not saved."

    private func formatRule(_ rule: FAARule) -> String {
        let writesOnlyTag = rule.enforceOnWriteOnly ? " [writes only]" : ""
        var lines = ["  [\(rule.id.uuidString)] \(rule.protectedPathPrefix)\(writesOnlyTag)\(doubleStarCompatibilityTag(for: rule))"]
        if !rule.allowedSignatures.isEmpty {
            lines.append("    Signatures: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))")
        }
        lines.append(contentsOf: responsibleProcessChecksLines(for: rule).map { "  " + $0 })
        return lines.joined(separator: "\n")
    }
}
