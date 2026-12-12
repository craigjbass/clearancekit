import Foundation

enum PresetPreviousValidation: Equatable {
    case valid([CELRuleDefinition])
    case invalid([PresetCatalogFinding])
}

// One previous file freezes the preset rules of one release, so a rule ID occurs at most one time in a file.
// The same rule ID in two files is correct: the writer keeps each file's definition as one frozen version.
enum PresetPreviousCheck {
    static func check(_ file: PresetSourceFile) -> PresetPreviousValidation {
        switch PresetJSONText.parse(file.text) {
        case .failure(let fault):
            return .invalid([PresetCatalogFinding(path: file.path, line: fault.line, ruleID: nil, text: fault.text)])
        case .success(let parsed):
            return check(file, parsed: parsed)
        }
    }

    private static func check(_ file: PresetSourceFile, parsed: Any) -> PresetPreviousValidation {
        if let duplicatePath = CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: file.text) {
            return .invalid([fileFinding(file, text: CELRuleJSONErrorText.message(for: .duplicateKey(path: duplicatePath)))])
        }
        guard let rules = parsed as? [Any] else {
            return .invalid([fileFinding(file, text: "the previous file must be a JSON list of rules.")])
        }
        var seenIDs: Set<UUID> = []
        var definitions: [CELRuleDefinition] = []
        var findings: [PresetCatalogFinding] = []
        for (index, rule) in rules.enumerated() {
            let line = ruleLine(index, in: file.text)
            let outcome = PresetRuleCheck.decode(ruleObject: rule, path: file.path, line: line)
            findings += outcome.findings
            if let ruleID = outcome.ruleID, !seenIDs.insert(ruleID).inserted {
                findings.append(PresetCatalogFinding(path: file.path, line: line, ruleID: ruleID, text: "the rule ID is also used by an earlier rule in this file."))
            }
            definitions += outcome.definition.map { [$0] } ?? []
        }
        guard findings.isEmpty else { return .invalid(findings) }
        return .valid(definitions)
    }

    private static func ruleLine(_ index: Int, in text: String) -> Int {
        guard let offset = CELRuleJSONKeyScanner.offsetOfElement(index, inRootArrayOf: text) else { return PresetJSONText.firstLine }
        return PresetJSONText.line(ofUTF8Offset: offset, in: text)
    }

    private static func fileFinding(_ file: PresetSourceFile, text: String) -> PresetCatalogFinding {
        PresetCatalogFinding(path: file.path, line: PresetJSONText.firstLine, ruleID: nil, text: text)
    }
}
