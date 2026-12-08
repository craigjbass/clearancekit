import Foundation

enum CELCacheabilityHint: Equatable, Sendable {
    case alwaysCacheable
    case notCacheableForSomeProcesses

    // A definition that does not compile is enforced by opfilter as deny-all,
    // which reads no input.
    init(for definition: CELRuleDefinition) {
        switch CELRuleDefinitionCompiler.compile(definition, source: .user) {
        case .success(let rule):
            self = rule.readsResponsible || rule.readsAncestors ? .notCacheableForSomeProcesses : .alwaysCacheable
        case .failure:
            self = .alwaysCacheable
        }
    }
}
