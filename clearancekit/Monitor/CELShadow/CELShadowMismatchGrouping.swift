//
//  CELShadowMismatchGrouping.swift
//  clearancekit
//

import Foundation

struct CELShadowRuleGroup: Identifiable {
    let ruleID: UUID
    let rulePath: String
    let mismatches: [CELShadowMismatch]

    var id: UUID { ruleID }
}

enum CELShadowMismatchGrouping {
    /// The input is oldest first, as `XPCClient.celShadowMismatches` publishes it.
    static func groups(_ mismatches: [CELShadowMismatch]) -> [CELShadowRuleGroup] {
        Dictionary(grouping: mismatches, by: \.ruleID)
            .map { ruleID, members in
                CELShadowRuleGroup(
                    ruleID: ruleID,
                    rulePath: members[0].rulePathPattern,
                    mismatches: members.reversed()
                )
            }
            .sorted {
                if $0.mismatches.count != $1.mismatches.count { return $0.mismatches.count > $1.mismatches.count }
                if $0.rulePath != $1.rulePath { return $0.rulePath < $1.rulePath }
                return $0.ruleID.uuidString < $1.ruleID.uuidString
            }
    }
}

enum CELShadowEvaluationTime {
    case notMeasured
    case mean(nanoseconds: UInt64)

    init(evaluatedCount: UInt64, totalNanoseconds: UInt64) {
        guard evaluatedCount > 0 else {
            self = .notMeasured
            return
        }
        self = .mean(nanoseconds: totalNanoseconds / evaluatedCount)
    }
}

extension CELShadowEvaluationTime {
    private static let nanosecondsPerMicrosecond: UInt64 = 1_000
    private static let notMeasuredText = "—"

    var text: String {
        switch self {
        case .notMeasured:
            return Self.notMeasuredText
        case .mean(let nanoseconds) where nanoseconds >= Self.nanosecondsPerMicrosecond:
            let tenthsOfMicroseconds = nanoseconds / (Self.nanosecondsPerMicrosecond / 10)
            return "\(tenthsOfMicroseconds / 10).\(tenthsOfMicroseconds % 10) µs"
        case .mean(let nanoseconds):
            return "\(nanoseconds) ns"
        }
    }
}
