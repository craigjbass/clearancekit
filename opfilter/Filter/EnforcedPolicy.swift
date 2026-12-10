//
//  EnforcedPolicy.swift
//  opfilter
//

import Foundation

enum CELEngineSetting {
    case decides
    case doesNotDecide

    init(celEngineDecides: Bool) {
        self = celEngineDecides ? .decides : .doesNotDecide
    }
}

struct DroppedEventRule: Equatable {
    let id: UUID
    let name: String
    let source: RuleSource
}

enum EnforcedClassification: Equatable {
    case noRuleApplies
    case processLevelOnly(DroppedEventRule)
    case ancestryRequired(DroppedEventRule)
}

// @unchecked because FAARule is a public type with no Sendable declaration.
// Both cases hold immutable values. Until the old engine is removed, the CEL
// case also holds the FAARules of the old engine for the CEL shadow evaluator.
enum EnforcedPolicy: @unchecked Sendable {
    case currentEngine([FAARule])
    case cel(CELDecidingPolicy, legacyRules: [FAARule])

    static func make(_ deciding: CELDecidingPolicy, legacyRules: [FAARule], setting: CELEngineSetting) -> EnforcedPolicy {
        switch setting {
        case .decides: return .cel(deciding, legacyRules: legacyRules)
        case .doesNotDecide: return .currentEngine(legacyRules)
        }
    }

    var rules: [FAARule] {
        switch self {
        case .currentEngine(let rules): return rules
        case .cel(_, let legacyRules): return legacyRules
        }
    }

    var mutePatterns: [String] {
        switch self {
        case .currentEngine(let rules): return rules.map(\.protectedPathPrefix)
        case .cel(let deciding, _): return deciding.mutePatterns
        }
    }

    func classify(path: String, secondaryPath: String?, reach: OperationReach) -> EnforcedClassification {
        switch self {
        case .currentEngine(let rules):
            return EnforcedClassification(classifyPaths(path, secondaryPath: secondaryPath, reach: reach, rules: rules))
        case .cel(let deciding, _):
            return EnforcedClassification(deciding.classify(path: path, secondaryPath: secondaryPath, reach: reach))
        }
    }
}

private extension EnforcedClassification {
    init(_ classification: PathRuleClassification) {
        switch classification {
        case .noRuleApplies:
            self = .noRuleApplies
        case .processLevelOnly(let matchingRule):
            self = .processLevelOnly(DroppedEventRule(matchingRule))
        case .ancestryRequired(let matchingRule):
            self = .ancestryRequired(DroppedEventRule(matchingRule))
        }
    }

    init(_ classification: CELPathClassification) {
        switch classification {
        case .noRuleApplies:
            self = .noRuleApplies
        case .processLevelOnly(let identity):
            self = .processLevelOnly(DroppedEventRule(identity))
        case .ancestryRequired(let identity):
            self = .ancestryRequired(DroppedEventRule(identity))
        }
    }
}

private extension DroppedEventRule {
    init(_ rule: FAARule) {
        self.init(id: rule.id, name: rule.protectedPathPrefix, source: rule.source)
    }

    init(_ identity: CELRuleIdentity) {
        self.init(id: identity.id, name: identity.appliesPath, source: identity.source)
    }
}
