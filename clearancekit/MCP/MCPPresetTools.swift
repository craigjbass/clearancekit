//
//  MCPPresetTools.swift
//  clearancekit
//
//  The MCP tool that lists the built-in app protection presets.
//

import Foundation

extension MCPDispatcher {
    @MainActor
    func runPresetTool(_ tool: MCPPresetToolName) throws -> JSONValue {
        switch tool {
        case .listPresets: return try listPresets()
        }
    }

    func presetToolDefinition(for tool: MCPPresetToolName) -> JSONValue {
        switch tool {
        case .listPresets:
            return MCPToolDefinition.json(
                name: .presets(.listPresets),
                description: "List all built-in app protection presets with enabled state. Each preset rule is CEL rule JSON, the format that add_rule and update_rule take.",
                parameters: [:]
            )
        }
    }

    // MARK: - list_presets

    @MainActor
    private func listPresets() throws -> JSONValue {
        let userRules = try mcpReceivedRuleLists(policyStore.readRuleLists()).userRules
        let lines = ["App Protection Presets:"] + builtInPresets.flatMap { presetLines(for: $0, userRules: userRules) }
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    private func presetLines(for preset: AppPreset, userRules: [CELRuleDefinition]) -> [String] {
        [
            "\n[\(presetStateLabel(for: preset, userRules: userRules))] \(preset.appName) — \(preset.id)",
            "  Installed: \(preset.isInstalled)",
        ] + preset.rules.flatMap(presetRuleLines(for:))
    }

    private func presetStateLabel(for preset: AppPreset, userRules: [CELRuleDefinition]) -> String {
        switch preset.enabledState(in: userRules) {
        case .enabled:          return preset.hasDrifted(in: userRules) ? "enabled (drifted)" : "enabled"
        case .partiallyEnabled: return "partial"
        case .disabled:         return "disabled"
        }
    }

    private func presetRuleLines(for rule: CELRuleDefinition) -> [String] {
        ["  Rule:", mcpRuleJSON(rule)]
    }
}
