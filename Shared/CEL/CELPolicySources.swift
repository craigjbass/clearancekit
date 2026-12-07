import Foundation

/// The rules of each tier that the deciding policy is built from. The user
/// lists end with the locked-down form of the suspect user rules.
struct CELPolicySources {
    let builtinRules: [FAARule]
    let managedRules: [FAARule]
    let managedCELRules: [CELRuleDefinition]
    let userRules: [FAARule]
    let userCELRules: [CELRuleDefinition]
}
