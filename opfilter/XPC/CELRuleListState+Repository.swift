//
//  CELRuleListState+Repository.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "cel-rule-stream")

extension CELRuleListState {
    private static let emptyList = Data("[]".utf8)

    /// The state that the CEL rule stream replies with before the server is
    /// configured. The server broadcasts the stored state to every subscriber
    /// when it is configured.
    static let notConfigured = CELRuleListState(
        userRulesData: emptyList,
        managedRulesData: emptyList,
        compileFailuresData: emptyList,
        celEngineDecides: true,
        readiness: .serviceNotConfigured
    )

    static func current(from repository: PolicyRepository) -> CELRuleListState {
        let managedRules = repository.managedCELRules()
        let userRules = repository.userCELRules()
        let compileFailures = CELRuleDefinitionCompiler.compileFailures(of: managedRules, source: .mdm)
            + CELRuleDefinitionCompiler.compileFailures(of: userRules, source: .user)
        return CELRuleListState(
            userRules: userRules,
            managedRules: managedRules,
            compileFailures: compileFailures,
            celEngineDecides: repository.celEngineDecides,
            droppingUnencodableRule: { ruleID in
                logger.fault("CELRuleListState: CEL rule \(ruleID.uuidString, privacy: .public) does not encode, so the CEL rule stream leaves it out")
            }
        )
    }
}
