import Foundation

enum CELRuleResponsibleUse: Equatable, Sendable {
    case noCELRuleReadsResponsible
    case aCELRuleReadsResponsible
}

enum CELPathClassification: Equatable {
    case noRuleApplies
    case processLevelOnly(CELRuleIdentity)
    case ancestryRequired(CELRuleIdentity)
}

// @unchecked because FAARule is a public type with no Sendable declaration.
// Every stored property is immutable.
struct CELDecidingPolicy: @unchecked Sendable {
    let faaRules: [FAARule]
    let policy: CELPolicy
    let compileFailures: [CELRuleCompileFailure]
    let responsibleUse: CELRuleResponsibleUse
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
            cost: CELCostModel.cost(of: expression),
            source: denyAllSource,
            stringConstants: []
        )
    }()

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
    init(_ sources: CELPolicySources) {
        var builder = CELDecidingPolicyBuilder()
        builder.addTranslated(sources.builtinRules)
        builder.addTranslated(sources.managedRules)
        builder.addDefinitions(sources.managedCELRules, source: .mdm)
        builder.addTranslated(sources.userRules)
        builder.addDefinitions(sources.userCELRules, source: .user)

        let faaRules = sources.builtinRules + sources.managedRules + sources.userRules
        self.init(
            faaRules: faaRules,
            policy: CELPolicy(rules: builder.rules),
            compileFailures: builder.compileFailures,
            responsibleUse: builder.responsibleUse,
            mutePatterns: faaRules.map(\.protectedPathPrefix) + builder.definitionAppliesPaths
        )
    }
}

private struct CELDecidingPolicyBuilder {
    private(set) var rules: [CELRule] = []
    private(set) var compileFailures: [CELRuleCompileFailure] = []
    private(set) var responsibleUse = CELRuleResponsibleUse.noCELRuleReadsResponsible
    private(set) var definitionAppliesPaths: [String] = []

    mutating func addTranslated(_ faaRules: [FAARule]) {
        for faaRule in faaRules {
            switch FAARuleTranslator.compile(faaRule) {
            case .success(let rule):
                rules.append(rule)
            case .failure(let error):
                rules.append(denyAllRule(replacing: faaRule))
                compileFailures.append(compileFailure(of: faaRule, error: error))
            }
        }
    }

    mutating func addDefinitions(_ definitions: [CELRuleDefinition], source: RuleSource) {
        for definition in definitions {
            switch CELRuleDefinitionCompiler.compile(definition, source: source) {
            case .success(let rule):
                add(definitionRule: rule)
            case .failure(let error):
                addFailure(of: definition, source: source, error: error)
            }
        }
    }

    private mutating func add(definitionRule rule: CELRule) {
        rules.append(rule)
        definitionAppliesPaths.append(rule.appliesPath)
        if rule.readsResponsible {
            responsibleUse = .aCELRuleReadsResponsible
        }
    }

    // A definition without a valid path is listed and left out: a deny-all rule
    // on an empty or invalid pattern would deny far more than the rule names.
    private mutating func addFailure(of definition: CELRuleDefinition, source: RuleSource, error: CELRuleCompileError) {
        compileFailures.append(CELRuleDefinitionCompiler.compileFailure(of: definition, source: source, error: error))
        switch error.enforcement {
        case .deniesAllAccess:
            add(definitionRule: denyAllRule(replacing: definition, source: source))
        case .notEnforced:
            return
        }
    }

    private func denyAllRule(replacing faaRule: FAARule) -> CELRule {
        CELRule(
            id: faaRule.id,
            source: faaRule.source,
            title: faaRule.protectedPathPrefix,
            appliesPath: faaRule.protectedPathPrefix,
            doubleStarParentMatching: faaRule.doubleStarParentMatching,
            appliesCondition: nil,
            evaluation: CELDecidingPolicy.denyAll,
            authorizationSessionDuration: faaRule.authorizationSessionDuration
        )
    }

    private func denyAllRule(replacing definition: CELRuleDefinition, source: RuleSource) -> CELRule {
        CELRule(
            id: definition.id,
            source: source,
            title: definition.title,
            appliesPath: definition.appliesPath,
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: nil,
            evaluation: CELDecidingPolicy.denyAll,
            authorizationSessionDuration: definition.authorizationSessionDuration
        )
    }

    private func compileFailure(of faaRule: FAARule, error: CELError) -> CELRuleCompileFailure {
        CELRuleCompileFailure(
            ruleID: faaRule.id,
            source: faaRule.source,
            title: faaRule.protectedPathPrefix,
            appliesPath: faaRule.protectedPathPrefix,
            errorText: String(describing: error),
            enforcement: .deniesAllAccess
        )
    }
}

private extension CELRule {
    var analyses: [CELAnalysis] {
        [appliesCondition?.analysis, evaluation.analysis].compactMap { $0 }
    }

    var readsAncestors: Bool {
        analyses.contains { $0.readsProcessAncestors || $0.readsResponsibleAncestors }
    }

    var readsResponsible: Bool {
        analyses.contains { $0.variablesRead.contains(.responsible) }
    }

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
