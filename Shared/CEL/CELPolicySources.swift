import Foundation

/// The rules of each tier that the deciding policy is built from. The user
/// list ends with the locked-down form of the suspect user rules.
struct CELPolicySources {
    let builtinRules: [CELRuleDefinition]
    let managedRules: [CELRuleDefinition]
    let userRules: [CELRuleDefinition]
}
