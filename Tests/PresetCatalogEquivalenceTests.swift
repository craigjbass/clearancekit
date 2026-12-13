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
    private static let catalogV1File = presetFolder.appendingPathComponent("previous/catalog-v1.json")

    // Only the Safari preset keeps the branch that allows a WebKit service
    // for a listed responsible process.
    private static let safariRuleIDs: Set<UUID> = [
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000001")!,
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000002")!,
        UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000003")!,
        UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752")!,
    ]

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

    private static func loadPreviousRules(in file: URL = previousFile) throws -> [UUID: CELRuleDefinition] {
        let fileData = try Data(contentsOf: file)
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

    // The processes that one listed value gives: the listed process first,
    // then its near misses. A listed WebKit service gives its near misses
    // only, because each WebKit service is a scenario of its own.
    private struct ListedValue {
        let isAncestor: Bool
        let isWebKitService: Bool
        let processes: [ScenarioProcess]
    }

    // The values come from the `in` lists of both rules, so a value that only
    // one rule lists is a scenario too. A responsible list names the same kind
    // of process as a process list.
    private static func listedValues(in evaluations: [String]) -> [ListedValue] {
        let webKitSignatures = Set(defaultResponsibleProcessChecks.map(\.description))
        var listed: [ListedValue] = []
        for evaluation in evaluations {
            for match in evaluation.matches(of: fieldTests) {
                let isAncestor = match.output.1 == ancestorSubject
                guard let field = CheckedField(rawValue: String(match.output.2)) else { continue }
                let values = match.output.3.matches(of: stringLiteral).map { String($0.output.1) }
                for value in values {
                    let isWebKitService = field == .signature && webKitSignatures.contains(value)
                    let candidates = candidateProcesses(for: value, of: field).dropFirst(isWebKitService ? 1 : 0)
                    let processes = candidates.map { candidate in
                        isAncestor ? ScenarioProcess(facts: stranger.facts, ancestors: [candidate]) : ScenarioProcess(facts: candidate)
                    }
                    listed.append(ListedValue(isAncestor: isAncestor, isWebKitService: isWebKitService, processes: processes))
                }
            }
        }
        return listed
    }

    private static func distinct(_ processes: [ScenarioProcess]) -> [ScenarioProcess] {
        var seen: Set<String> = []
        return processes.filter { process in
            let ancestorKeys = process.ancestors.map { "\($0.path) \($0.teamID) \($0.signingID)" }
            let key = ([process.facts.path, process.facts.teamID, process.facts.signingID] + ancestorKeys).joined(separator: "|")
            return seen.insert(key).inserted
        }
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

    // The core processes are the first listed process that is not a WebKit
    // service, the first listed ancestor, the near misses of both, and the
    // stranger, so the full event matrix runs allowed and denied processes.
    private static func scenarios(for previous: CELRuleDefinition, and preset: CELRuleDefinition) -> ScenarioMatrix {
        let listed = listedValues(in: [previous.evaluation, preset.evaluation])
        let candidates = distinct(listed.flatMap(\.processes) + [stranger])
        let firstProcess = listed.first { !$0.isAncestor && !$0.isWebKitService }
        let firstAncestor = listed.first { $0.isAncestor }
        let coreProcesses = distinct((firstProcess?.processes ?? []) + (firstAncestor?.processes ?? []) + [stranger])
        let listedAncestors = listed.filter(\.isAncestor).compactMap { $0.processes.first?.ancestors }
        return ScenarioMatrix(
            all: scenarios(of: candidates, services: defaultResponsibleProcessChecks)
                + webKitServiceScenarios(withAncestors: listedAncestors),
            core: scenarios(of: coreProcesses, services: Array(defaultResponsibleProcessChecks.prefix(1)))
        )
    }

    // A WebKit service whose ancestors hold a listed ancestor, so a rule that
    // allows by ancestry shows if it allows the WebKit service.
    private static func webKitServiceScenarios(withAncestors ancestorLists: [[CELProcessFacts]]) -> [Scenario] {
        defaultResponsibleProcessChecks.flatMap { signature in
            ancestorLists.map { ancestors in
                Scenario(process: ScenarioProcess(facts: webKitService(signature), ancestors: ancestors), responsible: nil)
            }
        }
    }

    private static func scenarios(of processes: [ScenarioProcess], services: [ProcessSignature]) -> [Scenario] {
        let ownProcess = processes.map { Scenario(process: $0, responsible: nil) }
        let responsibles: [ScenarioProcess?] = processes + [nil]
        let webKitServices = services.flatMap { signature in
            let service = ScenarioProcess(facts: webKitService(signature))
            return responsibles.map { Scenario(process: service, responsible: $0) }
        }
        return ownProcess + webKitServices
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

    private static let expectedPresetCount = 26
    private static let expectedRuleCount = 48

    @Test("the catalog holds 26 presets with 48 rules")
    func catalogHoldsEveryPreset() throws {
        let catalog = try Self.loadCatalog()

        #expect(catalog.count == Self.expectedPresetCount)
        #expect(catalog.flatMap(\.rules).count == Self.expectedRuleCount)
    }

    @Test("the preset rule IDs are the translated-v1 rule IDs")
    func presetRuleIDsAreTranslated() throws {
        let previousRules = try Self.loadPreviousRules()
        let presetRules = try Self.loadCatalog().flatMap(\.rules)

        #expect(Set(presetRules.map(\.id)) == Set(previousRules.keys))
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

    private enum WebKitServiceScope {
        case allowedForListedResponsible
        case denied
    }

    private static func webKitServiceScope(of ruleID: UUID) -> WebKitServiceScope {
        safariRuleIDs.contains(ruleID) ? .allowedForListedResponsible : .denied
    }

    private static let webKitServiceFacts = Set(defaultResponsibleProcessChecks.map { "\($0.teamID):\($0.signingID)" })

    private static func isWebKitService(_ process: CELProcessFacts) -> Bool {
        webKitServiceFacts.contains("\(process.teamID):\(process.signingID)")
    }

    private enum Outcome: Equatable {
        case notApplicable
        case decided(CELDecision)
        case failed
    }

    private static func outcome(of decision: CELPolicyDecision) -> Outcome {
        switch decision {
        case .noRuleApplies: .notApplicable
        case .decided(let verdict): .decided(verdict.decision)
        case .failed: .failed
        }
    }

    // The translated-v1 rule denies a WebKit service that has no responsible
    // process. A rule without the WebKit branch decides so for every
    // responsible process.
    private static func withoutResponsible(_ request: CELPolicyRequest) -> CELPolicyRequest {
        CELPolicyRequest(
            path: request.path,
            secondaryPath: request.secondaryPath,
            reach: request.reach,
            access: request.access,
            operation: request.operation,
            process: request.process,
            responsible: nil,
            processAncestors: request.processAncestors,
            responsibleAncestors: { [] }
        )
    }

    private static func describe(_ request: CELPolicyRequest) -> String {
        "\(request.access) \(request.operation) \(request.path) \(String(describing: request.secondaryPath)) by \(request.process) for \(String(describing: request.responsible))"
    }

    // Each request is one decision of each rule, so the test collects the
    // requests that decide differently and checks the list once per rule.
    private static func mismatches(of rule: CELRuleDefinition, against previous: CELRuleDefinition) throws -> [String] {
        let presetPolicy = CELPolicy(rules: [try compile(rule)])
        let previousPolicy = CELPolicy(rules: [try compile(previous)])
        let scope = webKitServiceScope(of: rule.id)
        var mismatches: [String] = []
        for request in requests(for: previous, and: rule) {
            let presetDecision = presetPolicy.decide(request)
            switch (scope, isWebKitService(request.process)) {
            case (.denied, true):
                let expected = outcome(of: previousPolicy.decide(withoutResponsible(request)))
                let actual = outcome(of: presetDecision)
                if actual != expected { mismatches.append("\(describe(request)): expected \(expected), got \(actual)") }
            case (.denied, false), (.allowedForListedResponsible, _):
                if presetDecision != previousPolicy.decide(request) { mismatches.append(describe(request)) }
            }
        }
        return mismatches
    }

    @Test("each preset rule decides as its translated-v1 rule, and only a Safari rule allows a WebKit service")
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

    // The scenarios vary process facts, and only a few events. A rule that
    // reads the event, or compares a process field other than by an `in`
    // list, can decide differently outside the scenarios, so each preset rule
    // may use such a token only where its translated-v1 rule uses it.
    private static let eventIdentifiers: Set<String> = ["operation", "access", "READ", "WRITE"]
    private static let stringFunctions: Set<String> = ["startsWith", "endsWith", "contains", "matches"]
    private static let pathIdentifier = "path"
    private static let topLevelPathFeature = "top-level path"
    private static let responsibleIdentifier = "responsible"

    private static func tokens(of evaluation: String) throws -> [CELTokenKind] {
        try CELLexer.tokens(of: evaluation).get().map(\.kind)
    }

    private static func identifiers(of evaluation: String) throws -> Set<String> {
        Set(try tokens(of: evaluation).compactMap { kind in
            guard case .identifier(let name) = kind else { return nil }
            return name
        })
    }

    private static func eventAndComparisonFeatures(of evaluation: String) throws -> Set<String> {
        let kinds = try tokens(of: evaluation)
        var features: Set<String> = []
        for (index, kind) in kinds.enumerated() {
            let previous = index > 0 ? kinds[index - 1] : nil
            let next = index + 1 < kinds.count ? kinds[index + 1] : nil
            switch kind {
            case .identifier(let name) where eventIdentifiers.contains(name) || stringFunctions.contains(name):
                features.insert(name)
            case .identifier(pathIdentifier) where previous != .dot:
                features.insert(topLevelPathFeature)
            case .equal, .notEqual:
                let isResponsibleNullTest = previous == .identifier(responsibleIdentifier) && next == .nullLiteral
                if !isResponsibleNullTest { features.insert(kind == .equal ? "==" : "!=") }
            case .less, .lessOrEqual, .greater, .greaterOrEqual:
                features.insert("ordering comparison")
            default:
                continue
            }
        }
        return features
    }

    @Test("each preset rule reads no event field and compares no process field that its translated-v1 rule does not")
    func eachPresetRuleReadsOnlyTranslatedInputs() throws {
        let previousRules = try Self.loadPreviousRules()
        for rule in try Self.loadCatalog().flatMap(\.rules) {
            let previous = try #require(previousRules[rule.id])
            let addedFeatures = try Self.eventAndComparisonFeatures(of: rule.evaluation).subtracting(Self.eventAndComparisonFeatures(of: previous.evaluation))
            let addedIdentifiers = try Self.identifiers(of: rule.evaluation).subtracting(Self.identifiers(of: previous.evaluation))
            #expect(addedFeatures == [], "rule \(rule.id)")
            #expect(addedIdentifiers == [], "rule \(rule.id)")
        }
    }

    @Test("each Safari rule keeps the responsible guard of its translated-v1 rule")
    func eachSafariRuleKeepsResponsibleGuard() throws {
        let previousRules = try Self.loadPreviousRules()
        let processes = defaultResponsibleProcessChecks.map(Self.webKitService) + [Self.stranger.facts]
        let safariRules = try Self.loadCatalog().flatMap(\.rules).filter { Self.safariRuleIDs.contains($0.id) }
        #expect(safariRules.count == 4)
        for rule in safariRules {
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

    @Test("each rule that is not a Safari rule never reads responsible")
    func eachOtherRuleNeverReadsResponsible() throws {
        let otherRules = try Self.loadCatalog().flatMap(\.rules).filter { !Self.safariRuleIDs.contains($0.id) }
        #expect(otherRules.count == 44)
        for rule in otherRules {
            let read = try Self.compile(rule).responsibleRead
            guard case .never = read else {
                Issue.record("rule \(rule.id): the preset rule reads responsible as \(read)")
                continue
            }
        }
    }

    // The catalog-v1 evaluation of each rule is `<WebKit guard> ? (<responsible
    // branch>) : <process branch>`. The tokens after the first colon outside
    // every parenthesis and bracket are the process branch.
    private static func processBranchTokens(of evaluation: String) throws -> [CELTokenKind] {
        let kinds = try tokens(of: evaluation)
        var depth = 0
        for (index, kind) in kinds.enumerated() {
            switch kind {
            case .leftParen, .leftBracket:
                depth += 1
            case .rightParen, .rightBracket:
                depth -= 1
            case .colon where depth == 0:
                return Array(kinds[(index + 1)...])
            default:
                continue
            }
        }
        Issue.record("the evaluation has no top-level colon: \(evaluation)")
        return []
    }

    // These rules allow every Apple process or allow by ancestry, which a
    // WebKit service can match, so each rule denies the WebKit services
    // before its process branch.
    private static let ruleIDsWithExplicitWebKitDeny: Set<UUID> = [
        UUID(uuidString: "8C044D2E-CE3B-473D-9D75-DEE2A6B24B21")!,
        UUID(uuidString: "2E8546E3-C08A-4877-986D-3E676A4B96F3")!,
        UUID(uuidString: "DF5BFEFE-4CE8-4FFF-BD16-000F3EEA1618")!,
        UUID(uuidString: "CBAA6EE3-009A-4969-B516-892162682F74")!,
    ]

    @Test("each rule that is not a Safari rule evaluates the process branch of its catalog-v1 rule, token for token")
    func eachOtherRuleKeepsTheCatalogV1ProcessBranch() throws {
        let catalogV1Rules = try Self.loadPreviousRules(in: Self.catalogV1File)
        let otherRules = try Self.loadCatalog().flatMap(\.rules).filter { rule in
            !Self.safariRuleIDs.contains(rule.id) && !Self.ruleIDsWithExplicitWebKitDeny.contains(rule.id)
        }
        #expect(otherRules.count == 40)
        for rule in otherRules {
            let catalogV1Rule = try #require(catalogV1Rules[rule.id])
            #expect(try Self.tokens(of: rule.evaluation) == Self.processBranchTokens(of: catalogV1Rule.evaluation), "rule \(rule.id)")
        }
    }

    @Test("each rule with an explicit WebKit deny evaluates the process branch of its catalog-v1 rule after the deny, token for token")
    func eachExplicitDenyRuleKeepsTheCatalogV1ProcessBranch() throws {
        let catalogV1Rules = try Self.loadPreviousRules(in: Self.catalogV1File)
        let explicitDenyRules = try Self.loadCatalog().flatMap(\.rules).filter { Self.ruleIDsWithExplicitWebKitDeny.contains($0.id) }
        #expect(explicitDenyRules.count == 4)
        for rule in explicitDenyRules {
            let catalogV1Rule = try #require(catalogV1Rules[rule.id])
            #expect(try Self.processBranchTokens(of: rule.evaluation) == Self.processBranchTokens(of: catalogV1Rule.evaluation), "rule \(rule.id)")
        }
    }
}
