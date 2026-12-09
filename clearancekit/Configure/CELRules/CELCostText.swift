//
//  CELCostText.swift
//  clearancekit
//

import Foundation

/// The cost line that the rule editor shows under a CEL editor after a passed check.
enum CELCostText {
    static func line(for cost: CELCost, locale: Locale) -> String {
        let limit = CELCostLimit.faaRule
        let fixedPart = "Cost: \(grouped(cost.fixed, locale)) of \(grouped(limit.fixed, locale))"
        guard cost.perAncestor > 0 else { return fixedPart }
        return "\(fixedPart), plus \(grouped(cost.perAncestor, locale)) of \(grouped(limit.perAncestor, locale)) for each ancestor"
    }

    private static func grouped(_ number: Int, _ locale: Locale) -> String {
        number.formatted(.number.grouping(.automatic).locale(locale))
    }
}
