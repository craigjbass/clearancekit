import Foundation

struct PresetFileRuleID: Equatable {
    let id: UUID
    let line: Int
}

struct PresetFileCheck {
    let path: String
    let presetID: String?
    let ruleIDs: [PresetFileRuleID]
    let preset: PresetDefinition?
    let findings: [PresetCatalogFinding]

    private static let rulesKey = "rules"
    private static let idKey = "id"
    private static let builtinRuleIDs = Set(builtinCELRules.map(\.id))
    private static let ruleEncodingOptions: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes, .fragmentsAllowed]

    static func check(_ file: PresetSourceFile) -> PresetFileCheck {
        switch PresetJSONText.parse(file.text) {
        case .failure(let fault):
            return refused(file, finding: PresetCatalogFinding(path: file.path, line: fault.line, ruleID: nil, text: fault.text))
        case .success(let parsed):
            return check(file, parsed: parsed)
        }
    }

    private static func check(_ file: PresetSourceFile, parsed: Any) -> PresetFileCheck {
        if let duplicatePath = CELRuleJSONKeyScanner.firstDuplicateKeyPath(in: file.text) {
            return refused(file, text: CELRuleJSONErrorText.message(for: .duplicateKey(path: duplicatePath)))
        }
        guard let object = parsed as? [String: Any] else {
            return refused(file, text: "the preset file must be a JSON object.")
        }
        let header = PresetFileHeader.decode(file.text)
        let headerFindings = unknownKeyFindings(in: object, file: file) + header.faults.map { fileFinding(file, text: $0) }
        let ruleChecks = checkRules(object[rulesKey], file: file)
        let ruleFindings = ruleChecks.flatMap(\.findings) + ruleIDFindings(ruleChecks, file: file)
        let findings = headerFindings + ruleFindings
        let definitions = ruleChecks.compactMap(\.definition)
        return PresetFileCheck(
            path: file.path,
            presetID: object[idKey] as? String,
            ruleIDs: ruleChecks.compactMap { check in check.ruleID.map { PresetFileRuleID(id: $0, line: check.line) } },
            preset: findings.isEmpty ? header.value.map { preset(from: $0, rules: definitions) } : nil,
            findings: findings
        )
    }

    private static func refused(_ file: PresetSourceFile, text: String) -> PresetFileCheck {
        refused(file, finding: fileFinding(file, text: text))
    }

    private static func refused(_ file: PresetSourceFile, finding: PresetCatalogFinding) -> PresetFileCheck {
        PresetFileCheck(path: file.path, presetID: nil, ruleIDs: [], preset: nil, findings: [finding])
    }

    private static func fileFinding(_ file: PresetSourceFile, text: String) -> PresetCatalogFinding {
        PresetCatalogFinding(path: file.path, line: PresetJSONText.firstLine, ruleID: nil, text: text)
    }

    private static func unknownKeyFindings(in object: [String: Any], file: PresetSourceFile) -> [PresetCatalogFinding] {
        object.keys
            .filter { !PresetFileHeader.keys.contains($0) }
            .sorted()
            .map { fileFinding(file, text: "\($0): this key is not part of a preset.") }
    }

    private static func preset(from header: PresetFileHeader, rules: [CELRuleDefinition]) -> PresetDefinition {
        PresetDefinition(
            id: header.id,
            appName: header.appName,
            appBundlePath: header.appBundlePath,
            description: header.description,
            symbolName: header.symbolName,
            isExperimental: header.isExperimental,
            rules: rules
        )
    }

    // MARK: Rules

    private struct CheckedRule {
        let line: Int
        let ruleID: UUID?
        let definition: CELRuleDefinition?
        let findings: [PresetCatalogFinding]
    }

    // The header decode reports a rules value that is missing or not a list, so no rule is checked then.
    private static func checkRules(_ value: Any?, file: PresetSourceFile) -> [CheckedRule] {
        guard let rules = value as? [Any] else { return [] }
        return rules.enumerated().map { index, rule in
            checkRule(rule, line: ruleLine(index, in: file.text), file: file)
        }
    }

    private static func ruleLine(_ index: Int, in text: String) -> Int {
        guard let offset = CELRuleJSONKeyScanner.offsetOfElement(index, inTopLevelArray: rulesKey, in: text) else {
            return PresetJSONText.firstLine
        }
        return PresetJSONText.line(ofUTF8Offset: offset, in: text)
    }

    // Each rule object is written back to JSON text, so the codec stays the one rule decoder.
    private static func checkRule(_ rule: Any, line: Int, file: PresetSourceFile) -> CheckedRule {
        let ruleData: Data
        do {
            ruleData = try JSONSerialization.data(withJSONObject: rule, options: ruleEncodingOptions)
        } catch {
            let finding = PresetCatalogFinding(path: file.path, line: line, ruleID: nil, text: "the rule cannot be read as JSON: \(error.localizedDescription)")
            return CheckedRule(line: line, ruleID: nil, definition: nil, findings: [finding])
        }
        let outcome = PresetRuleCheck.check(String(decoding: ruleData, as: UTF8.self), path: file.path, line: line)
        return CheckedRule(line: line, ruleID: outcome.ruleID, definition: outcome.definition, findings: outcome.findings)
    }

    private static func ruleIDFindings(_ rules: [CheckedRule], file: PresetSourceFile) -> [PresetCatalogFinding] {
        var seen: Set<UUID> = []
        var findings: [PresetCatalogFinding] = []
        for rule in rules {
            guard let ruleID = rule.ruleID else { continue }
            if builtinRuleIDs.contains(ruleID) {
                findings.append(PresetCatalogFinding(path: file.path, line: rule.line, ruleID: ruleID, text: "the rule ID belongs to a built-in rule."))
            }
            if !seen.insert(ruleID).inserted {
                findings.append(PresetCatalogFinding(path: file.path, line: rule.line, ruleID: ruleID, text: "the rule ID is also used by an earlier rule in this file."))
            }
        }
        return findings
    }
}

// MARK: Header

private enum PresetValueType {
    case string
    case stringOrNull
    case number
    case trueOrFalse
    case list

    var text: String {
        switch self {
        case .string: return "a string"
        case .stringOrNull: return "a string or null"
        case .number: return "a number"
        case .trueOrFalse: return "true or false"
        case .list: return "a list"
        }
    }
}

private enum PresetHeaderFault: Error {
    case missingField(String)
    case wrongType(String, PresetValueType)
    case unsupportedSchemaVersion(Int)

    var text: String {
        switch self {
        case .missingField(let key): return "\(key): this field is required."
        case .wrongType(let key, let expected): return "\(key): expected \(expected.text)."
        case .unsupportedSchemaVersion(let version): return "\(PresetFileHeader.Key.schemaVersion.stringValue): expected \(PresetFileHeader.supportedSchemaVersion), found \(version)."
        }
    }
}

private struct PresetFileHeader: Decodable {
    enum Key: String, CodingKey, CaseIterable {
        case schemaVersion, id, appName, appBundlePath, description, symbolName, isExperimental, rules
    }

    struct Decoded {
        let value: PresetFileHeader?
        let faults: [String]
    }

    static let keys = Set(Key.allCases.map(\.stringValue))
    static let supportedSchemaVersion = 1

    let id: String
    let appName: String
    let appBundlePath: String?
    let description: String
    let symbolName: String?
    let isExperimental: Bool

    static func decode(_ text: String) -> Decoded {
        do {
            return Decoded(value: try JSONDecoder().decode(PresetFileHeader.self, from: Data(text.utf8)), faults: [])
        } catch let fault as PresetHeaderFault {
            return Decoded(value: nil, faults: [fault.text])
        } catch let error as DecodingError {
            return Decoded(value: nil, faults: ["the preset file does not match the preset format: \(error.localizedDescription)"])
        } catch {
            return Decoded(value: nil, faults: ["the preset file cannot be read: \(error.localizedDescription)"])
        }
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: Key.self)
        let schemaVersion = try Self.required(Int.self, .schemaVersion, .number, in: container)
        guard schemaVersion == Self.supportedSchemaVersion else { throw PresetHeaderFault.unsupportedSchemaVersion(schemaVersion) }
        id = try Self.required(String.self, .id, .string, in: container)
        appName = try Self.required(String.self, .appName, .string, in: container)
        appBundlePath = try Self.nullableString(.appBundlePath, in: container)
        description = try Self.required(String.self, .description, .string, in: container)
        symbolName = try Self.nullableString(.symbolName, in: container)
        isExperimental = try Self.required(Bool.self, .isExperimental, .trueOrFalse, in: container)
        try Self.requireList(.rules, in: container)
    }

    private static func required<Value: Decodable>(
        _ type: Value.Type,
        _ key: Key,
        _ expected: PresetValueType,
        in container: KeyedDecodingContainer<Key>
    ) throws -> Value {
        guard container.contains(key) else { throw PresetHeaderFault.missingField(key.stringValue) }
        do {
            return try container.decode(type, forKey: key)
        } catch DecodingError.typeMismatch, DecodingError.valueNotFound, DecodingError.dataCorrupted {
            throw PresetHeaderFault.wrongType(key.stringValue, expected)
        }
    }

    // A null appBundlePath puts the preset in System Hardening, so the key is required and its value may be null.
    private static func nullableString(_ key: Key, in container: KeyedDecodingContainer<Key>) throws -> String? {
        guard container.contains(key) else { throw PresetHeaderFault.missingField(key.stringValue) }
        if try container.decodeNil(forKey: key) { return nil }
        return try required(String.self, key, .stringOrNull, in: container)
    }

    private static func requireList(_ key: Key, in container: KeyedDecodingContainer<Key>) throws {
        guard container.contains(key) else { throw PresetHeaderFault.missingField(key.stringValue) }
        do {
            _ = try container.nestedUnkeyedContainer(forKey: key)
        } catch DecodingError.typeMismatch, DecodingError.valueNotFound {
            throw PresetHeaderFault.wrongType(key.stringValue, .list)
        }
    }
}
