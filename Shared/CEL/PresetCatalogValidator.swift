import Foundation

enum PresetCatalogValidation: Equatable {
    case valid([PresetDefinition])
    case invalid([PresetCatalogFinding])
}

enum PresetCatalogValidator {
    static func validate(presets: [PresetSourceFile], order: PresetSourceFile) -> PresetCatalogValidation {
        let checks = presets.map(PresetFileCheck.check)
        let orderCheck = PresetOrderCheck.check(order, presetIDs: checks.compactMap(\.presetID))
        let findings = checks.flatMap(\.findings)
            + ruleIDsUsedInEarlierFiles(checks)
            + presetIDsUsedInEarlierFiles(checks)
            + orderCheck.findings
        guard findings.isEmpty else { return .invalid(findings) }
        let presetsByID = Dictionary(uniqueKeysWithValues: checks.compactMap(\.preset).map { ($0.id, $0) })
        return .valid(orderCheck.listedIDs.compactMap { presetsByID[$0] })
    }

    static func validateRuleFile(_ file: PresetSourceFile) -> [PresetCatalogFinding] {
        PresetRuleCheck.check(file.text, path: file.path, line: PresetJSONText.firstLine).findings
    }

    static func validatePresetFile(_ file: PresetSourceFile) -> [PresetCatalogFinding] {
        PresetFileCheck.check(file).findings
    }

    static func validatePrevious(_ files: [PresetSourceFile]) -> PresetPreviousValidation {
        var definitions: [CELRuleDefinition] = []
        var findings: [PresetCatalogFinding] = []
        for file in files {
            switch PresetPreviousCheck.check(file) {
            case .valid(let fileDefinitions): definitions += fileDefinitions
            case .invalid(let fileFindings): findings += fileFindings
            }
        }
        guard findings.isEmpty else { return .invalid(findings) }
        return .valid(definitions)
    }

    private static func ruleIDsUsedInEarlierFiles(_ checks: [PresetFileCheck]) -> [PresetCatalogFinding] {
        var firstPathByRuleID: [UUID: String] = [:]
        var findings: [PresetCatalogFinding] = []
        for check in checks {
            for rule in check.ruleIDs {
                guard let firstPath = firstPathByRuleID[rule.id] else {
                    firstPathByRuleID[rule.id] = check.path
                    continue
                }
                guard firstPath != check.path else { continue }
                findings.append(PresetCatalogFinding(path: check.path, line: rule.line, ruleID: rule.id, text: "the rule ID is also used in \(firstPath)."))
            }
        }
        return findings
    }

    private static func presetIDsUsedInEarlierFiles(_ checks: [PresetFileCheck]) -> [PresetCatalogFinding] {
        var firstPathByPresetID: [String: String] = [:]
        var findings: [PresetCatalogFinding] = []
        for check in checks {
            guard let presetID = check.presetID else { continue }
            guard let firstPath = firstPathByPresetID[presetID] else {
                firstPathByPresetID[presetID] = check.path
                continue
            }
            findings.append(PresetCatalogFinding(
                path: check.path,
                line: PresetJSONText.firstLine,
                ruleID: nil,
                text: "preset id \"\(presetID)\" is also used in \(firstPath)."
            ))
        }
        return findings
    }
}
