import Foundation

struct PresetDefinition: Equatable, Sendable {
    let id: String
    let appName: String
    let appBundlePath: String?
    let description: String
    let symbolName: String?
    let isExperimental: Bool
    let rules: [CELRuleDefinition]
}
