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
            return toolDef(
                name: .presets(.listPresets),
                description: "List all built-in app protection presets with enabled state and per-rule UUIDs.",
                params: [:]
            )
        }
    }

    // MARK: - list_presets

    @MainActor
    private func listPresets() -> JSONValue {
        let userRules = policyStore.userRules
        var lines: [String] = ["App Protection Presets:"]
        for preset in builtInPresets {
            let state = preset.enabledState(in: userRules)
            let drifted = preset.hasDrifted(in: userRules)
            let stateLabel: String
            switch state {
            case .enabled:          stateLabel = drifted ? "enabled (drifted)" : "enabled"
            case .partiallyEnabled: stateLabel = "partial"
            case .disabled:         stateLabel = "disabled"
            }
            lines.append("\n[\(stateLabel)] \(preset.appName) — \(preset.id)")
            lines.append("  Installed: \(preset.isInstalled)")
            for rule in preset.rules {
                let writesOnlyTag = rule.enforceOnWriteOnly ? " [writes only]" : ""
                lines.append("  Rule [\(rule.id.uuidString)]: \(rule.protectedPathPrefix)\(writesOnlyTag)\(doubleStarCompatibilityTag(for: rule))")
                if !rule.allowedSignatures.isEmpty {
                    lines.append("    Sigs: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))")
                }
            }
        }
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }
}
