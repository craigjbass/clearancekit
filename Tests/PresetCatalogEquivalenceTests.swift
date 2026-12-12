import Foundation
import Testing

@Suite("Preset catalog equivalence")
struct PresetCatalogEquivalenceTests {
    private static let repositoryRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    private static let presetFolder = repositoryRoot.appendingPathComponent("Presets")
    private static let presetFileExtension = "json"
    private static let orderFileName = "order.json"
    private static let orderFile = presetFolder.appendingPathComponent(orderFileName)
    private static let previousFile = presetFolder.appendingPathComponent("previous/translated-v1.json")

    private static let insideName = "item"
    private static let outsidePath = "/private/tmp/outside-every-preset/item"
    private static let wildcardReplacements: [(pattern: String, replacement: String)] = [("**", "nested/folder"), ("*", "user")]
    private static let fieldTests = #/(process|responsible|ancestor)\.(signature|path|team_id|signing_id) in \[([^\]]*)\]/#
    private static let stringLiteral = #/"([^"]*)"/#
    private static let responsibleSubject = "responsible"
    private static let ancestorSubject = "ancestor"

    private static let stranger = ScenarioProcess(facts: CELProcessFacts(path: "/private/tmp/stranger", teamID: "TEAMSTRANG", signingID: "com.example.stranger"))

    // MARK: Loading

    private static func loadCatalog() throws -> [PresetDefinition] {
        let fileNames = try FileManager.default.contentsOfDirectory(atPath: presetFolder.path)
            .filter { $0.hasSuffix(".\(presetFileExtension)") && $0 != orderFileName }
            .sorted()
        let presets = try fileNames.map { fileName in
            let url = presetFolder.appendingPathComponent(fileName)
            return PresetSourceFile(path: "Presets/\(fileName)", text: try String(contentsOf: url, encoding: .utf8))
        }
        let order = PresetSourceFile(path: "Presets/\(orderFileName)", text: try String(contentsOf: orderFile, encoding: .utf8))
        let validation = PresetCatalogValidator.validate(presets: presets, order: order)
        guard case .valid(let catalog) = validation else {
            Issue.record("The preset catalog is not valid: \(validation)")
            return []
        }
        return catalog
    }

    private static func loadPreviousRules() throws -> [UUID: CELRuleDefinition] {
        let fileData = try Data(contentsOf: previousFile)
        let items = try #require(try JSONSerialization.jsonObject(with: fileData) as? [Any])
        let definitions = try items.map { item in
            let itemData = try JSONSerialization.data(withJSONObject: item)
            let itemText = try #require(String(data: itemData, encoding: .utf8))
            return try CELRuleJSONCodec.decode(itemText).get()
        }
        return Dictionary(uniqueKeysWithValues: definitions.map { ($0.id, $0) })
    }

    private static func compile(_ definition: CELRuleDefinition) throws -> CELRule {
        try CELRuleDefinitionCompiler.compile(definition, source: .user).get()
    }

    // MARK: Scenarios

    private struct ScenarioProcess {
        let facts: CELProcessFacts
        let ancestors: [CELProcessFacts]

        init(facts: CELProcessFacts, ancestors: [CELProcessFacts] = []) {
            self.facts = facts
            self.ancestors = ancestors
        }
    }

    private enum CheckedField: String {
        case signature
        case path
        case teamID = "team_id"
        case signingID = "signing_id"
    }

    private static func facts(for value: String, of field: CheckedField) -> CELProcessFacts {
        switch field {
        case .signature:
            let parts = value.split(separator: ":", maxSplits: 1).map(String.init)
            return CELProcessFacts(path: "/Applications/Listed/\(parts[1])", teamID: parts[0], signingID: parts[1])
        case .path:
            return CELProcessFacts(path: value, teamID: stranger.facts.teamID, signingID: stranger.facts.signingID)
        case .teamID:
            return CELProcessFacts(path: "/Applications/Listed/team-member", teamID: value, signingID: "com.example.team-member")
        case .signingID:
            return CELProcessFacts(path: "/Applications/Listed/\(value)", teamID: "TEAMOTHER0", signingID: value)
        }
    }

    // The allowed processes come from the `in` lists of the translated rule.
    // The responsible lists repeat the process lists, so only the process and
    // ancestor lists are read. The WebKit service list is left out: each
    // WebKit service is a scenario of its own.
    private static func listedProcesses(in evaluation: String) -> [ScenarioProcess] {
        let webKitSignatures = Set(defaultResponsibleProcessChecks.map(\.description))
        var seen: Set<String> = []
        var processes: [ScenarioProcess] = []
        for match in evaluation.matches(of: fieldTests) {
            let subject = String(match.output.1)
            guard subject != responsibleSubject, let field = CheckedField(rawValue: String(match.output.2)) else { continue }
            let values = match.output.3.matches(of: stringLiteral).map { String($0.output.1) }
            for value in values where !(field == .signature && webKitSignatures.contains(value)) {
                guard seen.insert("\(subject) \(field.rawValue) \(value)").inserted else { continue }
                let listed = facts(for: value, of: field)
                switch subject {
                case ancestorSubject: processes.append(ScenarioProcess(facts: stranger.facts, ancestors: [listed]))
                default: processes.append(ScenarioProcess(facts: listed))
                }
            }
        }
        return processes
    }

    private static func webKitService(_ signature: ProcessSignature) -> CELProcessFacts {
        CELProcessFacts(path: "/System/Library/Frameworks/WebKit.framework/\(signature.signingID)", teamID: signature.teamID, signingID: signature.signingID)
    }

    private static func pathsToCheck(for appliesPath: String) -> [String] {
        let expanded = wildcardReplacements.reduce(appliesPath) { path, wildcard in
            path.replacingOccurrences(of: wildcard.pattern, with: wildcard.replacement)
        }
        let separator = expanded.hasSuffix("/") ? "" : "/"
        return [expanded, "\(expanded)\(separator)\(insideName)", outsidePath]
    }

    private struct Scenario {
        let process: ScenarioProcess
        let responsible: ScenarioProcess?
    }

    private static func scenarios(for previous: CELRuleDefinition) -> [Scenario] {
        let listed = listedProcesses(in: previous.evaluation)
        let candidates = listed + [stranger]
        let ownProcess = candidates.map { Scenario(process: $0, responsible: nil) }
        let webKitServices = defaultResponsibleProcessChecks.flatMap { signature in
            let service = ScenarioProcess(facts: webKitService(signature))
            let responsibles: [ScenarioProcess?] = candidates + [nil]
            return responsibles.map { Scenario(process: service, responsible: $0) }
        }
        return ownProcess + webKitServices
    }

    private static func requests(for scenario: Scenario, appliesPath: String) -> [CELPolicyRequest] {
        let operations = FileOperation.allCases.filter { $0.pathCount == .onePath }
        return pathsToCheck(for: appliesPath).flatMap { path in
            [CELAccessKind.read, .write].flatMap { access in
                operations.map { operation in
                    CELPolicyRequest(
                        path: path,
                        secondaryPath: nil,
                        reach: .singlePath,
                        access: access,
                        operation: operation.rawValue,
                        process: scenario.process.facts,
                        responsible: scenario.responsible?.facts,
                        processAncestors: { scenario.process.ancestors },
                        responsibleAncestors: { scenario.responsible?.ancestors ?? [] }
                    )
                }
            }
        }
    }

    // MARK: Tests

    @Test("every preset rule ID is a translated-v1 rule ID")
    func everyPresetRuleIDIsTranslated() throws {
        let previousRules = try Self.loadPreviousRules()
        let presetRules = try Self.loadCatalog().flatMap(\.rules)

        #expect(!presetRules.isEmpty)
        #expect(Set(presetRules.map(\.id)).isSubset(of: Set(previousRules.keys)))
    }

    @Test("each preset rule keeps the title, path, session length and double-star matching of its translated-v1 rule")
    func eachPresetRuleKeepsItsFixedFields() throws {
        let previousRules = try Self.loadPreviousRules()
        for rule in try Self.loadCatalog().flatMap(\.rules) {
            let previous = try #require(previousRules[rule.id])
            #expect(rule.title == previous.title)
            #expect(rule.appliesPath == previous.appliesPath)
            #expect(rule.authorizationSessionDuration == previous.authorizationSessionDuration)
            #expect(rule.doubleStarParentMatching == previous.doubleStarParentMatching)
        }
    }

    @Test("each preset rule decides as its translated-v1 rule")
    func eachPresetRuleDecidesAsTranslated() throws {
        let previousRules = try Self.loadPreviousRules()
        for rule in try Self.loadCatalog().flatMap(\.rules) {
            let previous = try #require(previousRules[rule.id])
            let presetPolicy = CELPolicy(rules: [try Self.compile(rule)])
            let previousPolicy = CELPolicy(rules: [try Self.compile(previous)])
            for scenario in Self.scenarios(for: previous) {
                for request in Self.requests(for: scenario, appliesPath: previous.appliesPath) {
                    let presetDecision = presetPolicy.decide(request)
                    let previousDecision = previousPolicy.decide(request)
                    #expect(
                        presetDecision == previousDecision,
                        "rule \(rule.id): \(request.access) \(request.operation) \(request.path) by \(request.process) for \(String(describing: request.responsible))"
                    )
                }
            }
        }
    }

    @Test("each preset rule keeps the responsible guard")
    func eachPresetRuleKeepsResponsibleGuard() throws {
        let previousRules = try Self.loadPreviousRules()
        let processes = defaultResponsibleProcessChecks.map(Self.webKitService) + [Self.stranger.facts]
        for rule in try Self.loadCatalog().flatMap(\.rules) {
            let previous = try #require(previousRules[rule.id])
            let presetRead = try Self.compile(rule).responsibleRead
            let previousRead = try Self.compile(previous).responsibleRead
            guard case .whenProcessMatches(let previousMatch) = previousRead else {
                Issue.record("rule \(rule.id): the translated-v1 rule has no responsible guard")
                continue
            }
            guard case .whenProcessMatches(let presetMatch) = presetRead else {
                Issue.record("rule \(rule.id): the preset rule reads responsible as \(presetRead), not behind a process guard")
                continue
            }
            for process in processes {
                #expect(presetMatch.matches(process) == previousMatch.matches(process), "rule \(rule.id): \(process)")
            }
        }
    }
}
