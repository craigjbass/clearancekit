import Foundation

enum CELCacheabilityHint: Equatable, Sendable {
    case alwaysCacheable
    case notCacheableForSomeProcesses

    init(for rule: CELRule) {
        self = rule.readsResponsible || rule.readsAncestors ? .notCacheableForSomeProcesses : .alwaysCacheable
    }
}
