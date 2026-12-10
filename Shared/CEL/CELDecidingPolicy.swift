import Foundation

enum CELPathClassification: Equatable {
    case noRuleApplies
    case processLevelOnly(CELRuleIdentity)
    case ancestryRequired(CELRuleIdentity)
}

struct CELDecidingPolicy: Sendable {
    let policy: CELPolicy
    let compileFailures: [CELRuleCompileFailure]
    let responsibleRead: CELResponsibleRead
    let mutePatterns: [String]

    private static let denyAllSource = "DENY"

    static let denyAll: CELCompiledProgram = {
        let expression = CELTypedExpression(
            root: .constant(index: 0),
            type: .decision,
            constants: CELConstantPool(values: [.decision(.deny)], stringSets: []),
            loopSlotCount: 0
        )
        return CELCompiledProgram(
            expression: CELTreeInterpreter(expression),
            analysis: CELAnalysis(expression),
            responsibleRead: .never,
            cost: CELCostModel.cost(of: expression),
            source: denyAllSource,
            stringConstants: []
        )
    }()

    // ES caches an allow per executable file and target file, so an allow is
    // cacheable only when no rule can read responsible for the process.
    func readsResponsible(for process: CELProcessFacts) -> Bool {
        responsibleRead.readsResponsible(for: process)
    }

    // Mirrors classifyPaths: the first rule in policy order that applies names
    // the result, and any applying rule that reads ancestors sends the event to
    // the slow path.
    func classify(path: String, secondaryPath: String?, reach: OperationReach) -> CELPathClassification {
        let primaryClassification = classify(path, reach: reach)
        guard let secondaryPath else { return primaryClassification }
        return primaryClassification.moreRestrictive(than: classify(secondaryPath, reach: reach))
    }

    private func classify(_ path: String, reach: OperationReach) -> CELPathClassification {
        let applying = policy.rules.filter { $0.applies(to: path, reach: reach) }
        guard let first = applying.first else { return .noRuleApplies }
        if applying.contains(where: \.readsAncestors) {
            return .ancestryRequired(first.identity)
        }
        return .processLevelOnly(first.identity)
    }
}

extension CELDecidingPolicy {
    static let reservedRuleIDText = "This ID belongs to a built-in rule."

    init(_ sources: CELPolicySources) {
        var builder = CELDecidingPolicyBuilder(reservedRuleIDs: Set(sources.builtinRules.map(\.id)))
        builder.addDefinitions(sources.builtinRules, source: .builtin)
        builder.addDefinitions(sources.managedRules, source: .mdm)
        builder.addDefinitions(sources.userRules, source: .user)

        self.init(
            policy: CELPolicy(rules: builder.rules),
            compileFailures: builder.compileFailures,
            responsibleRead: builder.responsibleRead,
            mutePatterns: builder.appliesPaths
        )
    }
}

private struct CELDecidingPolicyBuilder {
    let reservedRuleIDs: Set<UUID>
    private(set) var rules: [CELRule] = []
    private(set) var compileFailures: [CELRuleCompileFailure] = []
    private(set) var responsibleRead = CELResponsibleRead.never
    private(set) var appliesPaths: [String] = []

    init(reservedRuleIDs: Set<UUID>) {
        self.reservedRuleIDs = reservedRuleIDs
    }

    mutating func addDefinitions(_ definitions: [CELRuleDefinition], source: RuleSource) {
        for definition in definitions {
            guard !usesReservedID(definition, source: source) else {
                compileFailures.append(reservedIDFailure(of: definition, source: source))
                continue
            }
            switch CELRuleDefinitionCompiler.compile(definition, source: source) {
            case .success(let rule):
                add(rule)
            case .failure(let error):
                addFailure(of: definition, source: source, error: error)
            }
        }
    }

    // A built-in rule keeps its ID. A managed or user rule with the same ID is
    // listed and left out, so it cannot replace the built-in rule.
    private func usesReservedID(_ definition: CELRuleDefinition, source: RuleSource) -> Bool {
        switch source {
        case .builtin: return false
        case .mdm, .user: return reservedRuleIDs.contains(definition.id)
        }
    }

    private func reservedIDFailure(of definition: CELRuleDefinition, source: RuleSource) -> CELRuleCompileFailure {
        CELRuleCompileFailure(
            ruleID: definition.id,
            source: source,
            title: definition.title,
            appliesPath: definition.appliesPath,
            errorText: CELDecidingPolicy.reservedRuleIDText,
            enforcement: .notEnforced
        )
    }

    private mutating func add(_ rule: CELRule) {
        rules.append(rule)
        appliesPaths.append(rule.appliesPath)
        responsibleRead = responsibleRead.combined(with: rule.responsibleRead)
    }

    // A definition without a valid path is listed and left out: a deny-all rule
    // on an empty or invalid pattern would deny far more than the rule names.
    private mutating func addFailure(of definition: CELRuleDefinition, source: RuleSource, error: CELRuleCompileError) {
        compileFailures.append(CELRuleDefinitionCompiler.compileFailure(of: definition, source: source, error: error))
        switch error.enforcement {
        case .deniesAllAccess:
            add(denyAllRule(replacing: definition, source: source))
        case .notEnforced:
            return
        }
    }

    private func denyAllRule(replacing definition: CELRuleDefinition, source: RuleSource) -> CELRule {
        CELRule(
            id: definition.id,
            source: source,
            title: definition.title,
            appliesPath: definition.appliesPath,
            doubleStarParentMatching: definition.doubleStarParentMatching,
            appliesCondition: nil,
            evaluation: CELDecidingPolicy.denyAll,
            authorizationSessionDuration: definition.authorizationSessionDuration
        )
    }
}

private extension CELRule {
    func applies(to path: String, reach: OperationReach) -> Bool {
        if pathIsProtected(path, by: appliesPath) { return true }
        switch reach {
        case .singlePath: return false
        case .subtree: return pathContainsProtectedPaths(path, by: appliesPath, matching: doubleStarParentMatching)
        }
    }
}

private extension CELPathClassification {
    func moreRestrictive(than other: CELPathClassification) -> CELPathClassification {
        switch (self, other) {
        case (.ancestryRequired, _): return self
        case (_, .ancestryRequired): return other
        case (.processLevelOnly, _): return self
        case (_, .processLevelOnly): return other
        case (.noRuleApplies, .noRuleApplies): return .noRuleApplies
        }
    }
}
