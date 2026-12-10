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
        celEngineManagement: .userSetting,
        usesDeprecatedFAAPolicyKey: false,
        readiness: .serviceNotConfigured
    )

    static func current(from repository: PolicyRepository, enforcing decidingPolicy: CELDecidingPolicy) -> CELRuleListState {
        CELRuleListState(
            userRules: repository.userCELRules(),
            managedRules: repository.managedRules(),
            compileFailures: decidingPolicy.compileFailures,
            celEngineDecides: repository.celEngineDecides,
            celEngineManagement: repository.celEngineManagement,
            usesDeprecatedFAAPolicyKey: repository.usesDeprecatedFAAPolicyKey,
            droppingUnencodableRule: { ruleID in
                logger.fault("CELRuleListState: CEL rule \(ruleID.uuidString, privacy: .public) does not encode, so the CEL rule stream leaves it out")
            }
        )
    }
}
