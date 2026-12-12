import Foundation

struct PresetRuleCheckOutcome {
    let ruleID: UUID?
    let definition: CELRuleDefinition?
    let findings: [PresetCatalogFinding]
}

// Runs checks 1 to 6 of the preset catalog on one rule object. The codec
// decode also compiles the rule and validates applies.path and the title,
// so checks 2, 3 and the title part of check 4 come back as codec errors.
enum PresetRuleCheck {
    private enum TestCaseRole {
        case expectsDeny
        case expectsNoDeny
        case expectsAuthorization
    }

    private static let idKey = "id"

    private enum Decoded {
        case document(CompiledCELRuleDocument)
        case refused(PresetRuleCheckOutcome)
    }

    private static let ruleEncodingOptions: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]

    static func check(_ ruleText: String, path: String, line: Int) -> PresetRuleCheckOutcome {
        switch decode(ruleText, path: path, line: line) {
        case .refused(let outcome):
            return outcome
        case .document(let document):
            let definition = document.definition
            let faults = descriptionFaults(of: definition) + mitreFaults(of: definition) + testFaults(of: document)
            let findings = faults.map { PresetCatalogFinding(path: path, line: line, ruleID: definition.id, text: $0) }
            return PresetRuleCheckOutcome(ruleID: definition.id, definition: definition, findings: findings)
        }
    }

    static func check(ruleObject: Any, path: String, line: Int) -> PresetRuleCheckOutcome {
        switch writtenBack(ruleObject, path: path, line: line) {
        case .failure(let refused): return refused.outcome
        case .success(let ruleText): return check(ruleText, path: path, line: line)
        }
    }

    // Check 1 only: a rule in the frozen previous file is a copy of an older release and has no tests or MITRE IDs.
    static func decode(ruleObject: Any, path: String, line: Int) -> PresetRuleCheckOutcome {
        switch writtenBack(ruleObject, path: path, line: line) {
        case .failure(let refused):
            return refused.outcome
        case .success(let ruleText):
            switch decode(ruleText, path: path, line: line) {
            case .refused(let outcome):
                return outcome
            case .document(let document):
                return PresetRuleCheckOutcome(ruleID: document.definition.id, definition: document.definition, findings: [])
            }
        }
    }

    // Each rule object is written back to JSON text, so the codec stays the one rule decoder.
    private static func writtenBack(_ ruleObject: Any, path: String, line: Int) -> Result<String, RefusedRule> {
        do {
            let ruleData = try JSONSerialization.data(withJSONObject: ruleObject, options: ruleEncodingOptions)
            return .success(String(decoding: ruleData, as: UTF8.self))
        } catch {
            let finding = PresetCatalogFinding(path: path, line: line, ruleID: nil, text: "the rule cannot be read as JSON: \(error.localizedDescription)")
            return .failure(RefusedRule(outcome: PresetRuleCheckOutcome(ruleID: nil, definition: nil, findings: [finding])))
        }
    }

    private struct RefusedRule: Error {
        let outcome: PresetRuleCheckOutcome
    }

    private static func decode(_ ruleText: String, path: String, line: Int) -> Decoded {
        switch CELRuleJSONCodec.decodeCompiled(ruleText) {
        case .failure(.syntax(let syntaxLine, let column, _)):
            let fault = PresetJSONSyntaxFault(line: line + syntaxLine - PresetJSONText.firstLine, column: column)
            let finding = PresetCatalogFinding(path: path, line: fault.line, ruleID: nil, text: fault.text)
            return .refused(PresetRuleCheckOutcome(ruleID: nil, definition: nil, findings: [finding]))
        case .failure(let error):
            let ruleID = declaredRuleID(in: ruleText)
            let finding = PresetCatalogFinding(path: path, line: line, ruleID: ruleID, text: CELRuleJSONErrorText.message(for: error))
            return .refused(PresetRuleCheckOutcome(ruleID: ruleID, definition: nil, findings: [finding]))
        case .success(let document):
            return .document(document)
        }
    }

    // The codec refused the rule, so the ID is read from the raw JSON only to name the rule in the finding.
    // A rule with no readable ID gives nil, and the finding names no rule.
    private static func declaredRuleID(in ruleText: String) -> UUID? {
        guard case .success(let parsed) = PresetJSONText.parse(ruleText),
              let object = parsed as? [String: Any],
              let identifier = object[idKey] as? String else { return nil }
        return UUID(uuidString: identifier)
    }

    private static func descriptionFaults(of definition: CELRuleDefinition) -> [String] {
        guard isBlank(definition.ruleDescription) else { return [] }
        return ["description: the description is empty."]
    }

    private static func isBlank(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private static func mitreFaults(of definition: CELRuleDefinition) -> [String] {
        guard !definition.mitreTechniqueIDs.isEmpty else { return ["mitre: the rule names no MITRE ATT&CK technique."] }
        return definition.mitreTechniqueIDs.compactMap(mitreFault(of:))
    }

    private static func mitreFault(of techniqueID: MITRETechniqueID) -> String? {
        guard let technique = MITRETechniqueCatalog.technique(for: techniqueID) else {
            return "mitre: \(techniqueID.identifier) is not in the MITRE ATT&CK catalog."
        }
        switch technique.status {
        case .active: return nil
        case .deprecated: return "mitre: \(techniqueID.identifier) is deprecated in MITRE ATT&CK."
        case .revoked: return "mitre: \(techniqueID.identifier) is revoked in MITRE ATT&CK."
        }
    }

    private static func testFaults(of document: CompiledCELRuleDocument) -> [String] {
        let tests = document.definition.tests
        let roles = tests.map { role(of: $0.expected) }
        var faults: [String] = []
        if !roles.contains(.expectsDeny) {
            faults.append("tests: no test case expects \(CELRuleJSONCodec.outcomeName(.deny)).")
        }
        if !roles.contains(.expectsNoDeny) {
            faults.append("tests: no test case expects \(CELRuleJSONCodec.outcomeName(.allow)) or \(CELRuleJSONCodec.outcomeName(.notApplicable)).")
        }
        let results = CELRuleTestRunner.run(tests, against: document.rule)
        let failedLines = zip(tests, results).enumerated().compactMap { index, pair in
            CELRuleJSONErrorText.testResultLine(
                label: CELRuleJSONErrorText.testCaseLabel(of: pair.0, at: index),
                expected: pair.0.expected,
                result: pair.1
            )
        }
        return faults + failedLines
    }

    private static func role(of outcome: CELRuleTestOutcome) -> TestCaseRole {
        switch outcome {
        case .deny: return .expectsDeny
        case .allow, .notApplicable: return .expectsNoDeny
        case .requireAuthorization: return .expectsAuthorization
        }
    }
}
