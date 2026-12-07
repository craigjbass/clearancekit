//
//  CELRuleListState+Repository.swift
//  opfilter
//

import Foundation

extension CELRuleListState {
    private static let emptyList = Data("[]".utf8)

    /// The state that the CEL rule stream replies with before the server is
    /// configured. A missing cel_engine_decides row reads true. The server
    /// broadcasts the stored state to every subscriber when it is configured.
    static let notConfigured = CELRuleListState(
        userRulesData: emptyList,
        managedRulesData: emptyList,
        compileFailuresData: emptyList,
        celEngineDecides: true
    )

    /// Every stored definition has a finite session duration: the repository,
    /// the MDM parser and the JSON database rows reject the other values. So
    /// the JSON encoding cannot fail.
    static func current(from repository: PolicyRepository) -> CELRuleListState {
        let managedRules = repository.managedCELRules()
        let userRules = repository.userCELRules()
        let compileFailures = CELRuleDefinitionCompiler.compileFailures(of: managedRules, source: .mdm)
            + CELRuleDefinitionCompiler.compileFailures(of: userRules, source: .user)
        do {
            return try CELRuleListState(
                userRules: userRules,
                managedRules: managedRules,
                compileFailures: compileFailures,
                celEngineDecides: repository.celEngineDecides
            )
        } catch let error as EncodingError {
            fatalError("CELRuleListState: Failed to encode the CEL rule list — this is a bug: \(error)")
        } catch {
            fatalError("CELRuleListState: JSONEncoder threw an error that is not an EncodingError: \(error)")
        }
    }
}
