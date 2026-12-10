//
//  MCPAllowRiskGate.swift
//  clearancekit
//

import Foundation

enum AllowRiskAcknowledgement {
    case acknowledged
    case notAcknowledged
}

func requireAllowRiskAcknowledgement(for definition: CELRuleDefinition, acknowledgement: AllowRiskAcknowledgement) throws {
    let risk = allowRisk(for: definition)
    guard risk != .noKnownRisk else { return }
    guard case .notAcknowledged = acknowledgement else { return }
    throw MCPToolFailure.allowRiskNotAcknowledged(risk)
}
