//
//  EnforcedPolicy.swift
//  opfilter
//

import Foundation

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

struct EnforcedPolicy: Sendable {
    let deciding: CELDecidingPolicy

    init(_ deciding: CELDecidingPolicy) {
        self.deciding = deciding
    }

    static let noRules = EnforcedPolicy(CELDecidingPolicy(CELPolicySources(builtinRules: [], managedRules: [], userRules: [])))

    static let builtinRulesOnly = EnforcedPolicy(CELDecidingPolicy(CELPolicySources(builtinRules: builtinCELRules, managedRules: [], userRules: [])))

    var mutePatterns: [String] {
        deciding.mutePatterns
    }

    func classify(path: String, secondaryPath: String?, reach: OperationReach) -> EnforcedClassification {
        EnforcedClassification(deciding.classify(path: path, secondaryPath: secondaryPath, reach: reach))
    }
}

private extension EnforcedClassification {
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
    init(_ identity: CELRuleIdentity) {
        self.init(id: identity.id, name: identity.appliesPath, source: identity.source)
    }
}
