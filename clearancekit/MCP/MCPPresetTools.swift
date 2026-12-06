//
//  MCPPresetTools.swift
//  clearancekit
//
//  The MCP tool that lists the built-in app protection presets.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runPresetTool(_ tool: MCPPresetToolName) -> JSONValue {
        switch tool {
        case .listPresets: return listPresets()
        }
    }

    func presetToolDefinition(for tool: MCPPresetToolName) -> JSONValue {
        switch tool {
        case .listPresets:
            return MCPToolDefinition.json(
                name: .presets(.listPresets),
                description: "List all built-in app protection presets with enabled state and per-rule UUIDs.",
                parameters: [:]
            )
        }
    }

    // MARK: - list_presets

    @MainActor
    private func listPresets() -> JSONValue {
        let userRules = policyStore.userRules
        let lines = ["App Protection Presets:"] + builtInPresets.flatMap { presetLines(for: $0, userRules: userRules) }
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    private func presetLines(for preset: AppPreset, userRules: [FAARule]) -> [String] {
        [
            "\n[\(presetStateLabel(for: preset, userRules: userRules))] \(preset.appName) — \(preset.id)",
            "  Installed: \(preset.isInstalled)",
        ] + preset.rules.flatMap(presetRuleLines(for:))
    }

    private func presetStateLabel(for preset: AppPreset, userRules: [FAARule]) -> String {
        switch preset.enabledState(in: userRules) {
        case .enabled:          return preset.hasDrifted(in: userRules) ? "enabled (drifted)" : "enabled"
        case .partiallyEnabled: return "partial"
        case .disabled:         return "disabled"
        }
    }

    private func presetRuleLines(for rule: FAARule) -> [String] {
        let writesOnlyTag = rule.enforceOnWriteOnly ? " [writes only]" : ""
        let ruleLine = "  Rule [\(rule.id.uuidString)]: \(rule.protectedPathPrefix)\(writesOnlyTag)\(doubleStarCompatibilityTag(for: rule))"
        guard !rule.allowedSignatures.isEmpty else { return [ruleLine] }
        return [ruleLine, "    Sigs: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))"]
    }
}
