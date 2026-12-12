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
    private static let fieldTests = #/(process|responsible|ancestor)\.(signature|path|team_id|signing_id)\s+in\s+\[([^\]]*)\]/#
    private static let stringLiteral = #/"([^"]*)"/#
    private static let ancestorSubject = "ancestor"
    private static let nearMissSigningID = "com.example.near-miss"
    private static let nearMissSuffix = "-near-miss"
    private static let nearMissTeamSuffix = "X"
    private static let teamMemberSigningID = "com.example.team-member"
    private static let otherTeamID = "TEAMOTHER0"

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

    // Each listed value gives the process that the list names and near-miss
    // processes that differ in one field, so a hand-written list that is
    // wider than the translated list gives a different decision.
    private static func candidateProcesses(for value: String, of field: CheckedField) -> [CELProcessFacts] {
        switch field {
        case .signature:
            let parts = value.split(separator: ":", maxSplits: 1).map(String.init)
            let teamID = parts[0]
            let signingID = parts[1]
            return [
                CELProcessFacts(path: "/Applications/Listed/\(signingID)", teamID: teamID, signingID: signingID),
                CELProcessFacts(path: "/Applications/Listed/\(signingID)", teamID: stranger.facts.teamID, signingID: signingID),
                CELProcessFacts(path: "/Applications/Listed/\(signingID)", teamID: teamID, signingID: nearMissSigningID),
            ]
        case .path:
            return [
                CELProcessFacts(path: value, teamID: stranger.facts.teamID, signingID: stranger.facts.signingID),
                CELProcessFacts(path: "\(value)\(nearMissSuffix)", teamID: stranger.facts.teamID, signingID: stranger.facts.signingID),
            ]
        case .teamID:
            return [
                CELProcessFacts(path: "/Applications/Listed/team-member", teamID: value, signingID: teamMemberSigningID),
                CELProcessFacts(path: "/Applications/Listed/team-member", teamID: "\(value)\(nearMissTeamSuffix)", signingID: teamMemberSigningID),
            ]
        case .signingID:
            return [
                CELProcessFacts(path: "/Applications/Listed/\(value)", teamID: otherTeamID, signingID: value),
                CELProcessFacts(path: "/Applications/Listed/\(value)", teamID: otherTeamID, signingID: "\(value)\(nearMissSuffix)"),
            ]
        }
    }

    // The processes come from the `in` lists of both rules, so a value that
    // only one rule lists is a scenario too. A responsible list names the same
    // kind of process as a process list. A listed WebKit service is left out:
    // each WebKit service is a scenario of its own.
    private static func listedProcesses(in evaluations: [String]) -> [ScenarioProcess] {
        let webKitSignatures = Set(defaultResponsibleProcessChecks.map(\.description))
        var seen: Set<String> = []
        var processes: [ScenarioProcess] = []
        for evaluation in evaluations {
            for match in evaluation.matches(of: fieldTests) {
                let isAncestor = match.output.1 == ancestorSubject
                guard let field = CheckedField(rawValue: String(match.output.2)) else { continue }
                let values = match.output.3.matches(of: stringLiteral).map { String($0.output.1) }
                for value in values {
                    let isWebKitService = field == .signature && webKitSignatures.contains(value)
                    let candidates = candidateProcesses(for: value, of: field).dropFirst(isWebKitService ? 1 : 0)
                    for candidate in candidates {
                        guard seen.insert("\(isAncestor) \(candidate.path) \(candidate.teamID) \(candidate.signingID)").inserted else { continue }
                        processes.append(isAncestor ? ScenarioProcess(facts: stranger.facts, ancestors: [candidate]) : ScenarioProcess(facts: candidate))
                    }
                }
            }
        }
        return processes
    }

    private static func webKitService(_ signature: ProcessSignature) -> CELProcessFacts {
        CELProcessFacts(path: "/System/Library/Frameworks/WebKit.framework/\(signature.signingID)", teamID: signature.teamID, signingID: signature.signingID)
    }

    private struct CheckedPaths {
        let protected: String
        let inside: String
        let parent: String
        let outside: String

        var all: [String] { [protected, inside, parent, outside] }
    }

    private static func pathsToCheck(for appliesPath: String) -> CheckedPaths {
        let expanded = wildcardReplacements.reduce(appliesPath) { path, wildcard in
            path.replacingOccurrences(of: wildcard.pattern, with: wildcard.replacement)
        }
        let separator = expanded.hasSuffix("/") ? "" : "/"
        let parent = URL(fileURLWithPath: expanded).deletingLastPathComponent().path
        return CheckedPaths(protected: expanded, inside: "\(expanded)\(separator)\(insideName)", parent: parent, outside: outsidePath)
    }

    private struct Scenario {
        let process: ScenarioProcess
        let responsible: ScenarioProcess?
    }

    // The full product of the process matrix and the event matrix took about
    // 80 seconds of CPU time, so the two matrices run apart: every scenario
    // runs the core events, and the core scenarios run every event.
    private struct ScenarioMatrix {
        let all: [Scenario]
        let core: [Scenario]
    }

    private static func scenarios(for previous: CELRuleDefinition, and preset: CELRuleDefinition) -> ScenarioMatrix {
        let listed = listedProcesses(in: [previous.evaluation, preset.evaluation])
        let candidates = listed + [stranger]
        let ownProcess = candidates.map { Scenario(process: $0, responsible: nil) }
        let webKitServices = defaultResponsibleProcessChecks.flatMap { signature in
            let service = ScenarioProcess(facts: webKitService(signature))
            let responsibles: [ScenarioProcess?] = candidates + [nil]
            return responsibles.map { Scenario(process: service, responsible: $0) }
        }
        let firstService = ScenarioProcess(facts: webKitService(defaultResponsibleProcessChecks[0]))
        let coreProcesses = Array(listed.prefix(1)) + [stranger]
        let coreResponsibles: [ScenarioProcess?] = coreProcesses + [nil]
        let core = coreProcesses.map { Scenario(process: $0, responsible: nil) }
            + coreResponsibles.map { Scenario(process: firstService, responsible: $0) }
        return ScenarioMatrix(all: ownProcess + webKitServices, core: core)
    }

    private struct PathPair {
        let path: String
        let secondaryPath: String?
        let reach: OperationReach
    }

    private struct ScenarioEvent {
        let operation: FileOperation
        let paths: PathPair
        let access: CELAccessKind
    }

    // A one-path operation checks the path itself. A two-path operation
    // checks both paths and every protected path beneath them, as a move or
    // copy of a folder does.
    private static func pathPairs(for operation: FileOperation, appliesPath: String) -> [PathPair] {
        let paths = pathsToCheck(for: appliesPath)
        switch operation.pathCount {
        case .onePath:
            return paths.all.map { PathPair(path: $0, secondaryPath: nil, reach: .singlePath) }
        case .twoPaths:
            return paths.all.flatMap { path in
                [paths.inside, paths.outside].map { PathPair(path: path, secondaryPath: $0, reach: .subtree) }
            }
        }
    }

    private static func allEvents(for appliesPath: String) -> [ScenarioEvent] {
        FileOperation.allCases.flatMap { operation in
            pathPairs(for: operation, appliesPath: appliesPath).flatMap { pair in
                [CELAccessKind.read, .write].map { ScenarioEvent(operation: operation, paths: pair, access: $0) }
            }
        }
    }

    private static func coreEvents(for appliesPath: String) -> [ScenarioEvent] {
        let paths = pathsToCheck(for: appliesPath)
        let insideOpen = PathPair(path: paths.inside, secondaryPath: nil, reach: .singlePath)
        let protectedOpen = PathPair(path: paths.protected, secondaryPath: nil, reach: .singlePath)
        let moveOut = PathPair(path: paths.inside, secondaryPath: paths.outside, reach: .subtree)
        return [
            ScenarioEvent(operation: .open, paths: insideOpen, access: .read),
            ScenarioEvent(operation: .open, paths: insideOpen, access: .write),
            ScenarioEvent(operation: .open, paths: protectedOpen, access: .read),
            ScenarioEvent(operation: .rename, paths: moveOut, access: .write),
        ]
    }

    private static func requests(for previous: CELRuleDefinition, and preset: CELRuleDefinition) -> [CELPolicyRequest] {
        let matrix = scenarios(for: previous, and: preset)
        let appliesPath = previous.appliesPath
        let core = coreEvents(for: appliesPath)
        let all = allEvents(for: appliesPath)
        return matrix.all.flatMap { scenario in core.map { request(scenario, $0) } }
            + matrix.core.flatMap { scenario in all.map { request(scenario, $0) } }
    }

    private static func request(_ scenario: Scenario, _ event: ScenarioEvent) -> CELPolicyRequest {
        CELPolicyRequest(
            path: event.paths.path,
            secondaryPath: event.paths.secondaryPath,
            reach: event.paths.reach,
            access: event.access,
            operation: event.operation.rawValue,
            process: scenario.process.facts,
            responsible: scenario.responsible?.facts,
            processAncestors: { scenario.process.ancestors },
            responsibleAncestors: { scenario.responsible?.ancestors ?? [] }
        )
    }

    // MARK: Tests

    @Test("every preset rule ID is a translated-v1 rule ID")
    func everyPresetRuleIDIsTranslated() throws {
        let previousRules = try Self.loadPreviousRules()
        let presetRules = try Self.loadCatalog().flatMap(\.rules)

        #expect(!presetRules.isEmpty)
        #expect(Set(presetRules.map(\.id)).isSubset(of: Set(previousRules.keys)))
    }

    @Test("each preset rule keeps the title, path, condition, session length and double-star matching of its translated-v1 rule")
    func eachPresetRuleKeepsItsFixedFields() throws {
        let previousRules = try Self.loadPreviousRules()
        for rule in try Self.loadCatalog().flatMap(\.rules) {
            let previous = try #require(previousRules[rule.id])
            #expect(rule.title == previous.title)
            #expect(rule.appliesPath == previous.appliesPath)
            #expect(rule.appliesCondition == previous.appliesCondition)
            #expect(rule.authorizationSessionDuration == previous.authorizationSessionDuration)
            #expect(rule.doubleStarParentMatching == previous.doubleStarParentMatching)
        }
    }

    // Each request is one decision of each rule, so the test collects the
    // requests that decide differently and checks the list once per rule.
    private static func mismatches(of rule: CELRuleDefinition, against previous: CELRuleDefinition) throws -> [String] {
        let presetPolicy = CELPolicy(rules: [try compile(rule)])
        let previousPolicy = CELPolicy(rules: [try compile(previous)])
        var mismatches: [String] = []
        for request in requests(for: previous, and: rule) where presetPolicy.decide(request) != previousPolicy.decide(request) {
            mismatches.append("\(request.access) \(request.operation) \(request.path) \(String(describing: request.secondaryPath)) by \(request.process) for \(String(describing: request.responsible))")
        }
        return mismatches
    }

    @Test("each preset rule decides as its translated-v1 rule")
    func eachPresetRuleDecidesAsTranslated() async throws {
        let previousRules = try Self.loadPreviousRules()
        let pairs = try Self.loadCatalog().flatMap(\.rules).map { rule in
            (rule: rule, previous: try #require(previousRules[rule.id]))
        }
        let mismatchesByRule = try await withThrowingTaskGroup(of: (UUID, [String]).self) { group in
            for pair in pairs {
                group.addTask { (pair.rule.id, try Self.mismatches(of: pair.rule, against: pair.previous)) }
            }
            return try await group.reduce(into: [UUID: [String]]()) { $0[$1.0] = $1.1 }
        }
        #expect(mismatchesByRule.count == pairs.count)
        for (ruleID, mismatches) in mismatchesByRule.sorted(by: { $0.key.uuidString < $1.key.uuidString }) {
            #expect(mismatches == [], "rule \(ruleID)")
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
