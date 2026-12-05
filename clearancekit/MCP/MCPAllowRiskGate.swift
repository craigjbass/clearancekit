//
//  MCPAllowRiskGate.swift
//  clearancekit
//

import Foundation

enum AllowRiskAcknowledgement {
    case acknowledged
    case notAcknowledged
}

func requireAllowRiskAcknowledgement(for rule: FAARule, acknowledgement: AllowRiskAcknowledgement) throws {
    let risk = allowRisk(for: rule)
    guard risk != .noKnownRisk else { return }
    guard case .notAcknowledged = acknowledgement else { return }
    throw MCPToolFailure.allowRiskNotAcknowledged(risk)
}
