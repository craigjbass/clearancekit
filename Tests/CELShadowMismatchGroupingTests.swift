//
//  CELShadowMismatchGroupingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CELShadowMismatchGrouping")
struct CELShadowMismatchGroupingTests {

    @Test("mismatches of one rule form one group")
    func groupsByRuleID() {
        let ruleID = UUID()
        let mismatches = [
            makeMismatch(ruleID: ruleID, rulePath: "/a", path: "/a/1"),
            makeMismatch(ruleID: UUID(), rulePath: "/b", path: "/b/1"),
            makeMismatch(ruleID: ruleID, rulePath: "/a", path: "/a/2"),
        ]

        let groups = CELShadowMismatchGrouping.groups(mismatches)

        #expect(groups.count == 2)
        #expect(groups.first { $0.ruleID == ruleID }?.mismatches.count == 2)
    }

    @Test("groups with more mismatches come first")
    func ordersByCountHighestFirst() {
        let busyID = UUID()
        let mismatches = [
            makeMismatch(ruleID: UUID(), rulePath: "/a", path: "/a/1"),
            makeMismatch(ruleID: busyID, rulePath: "/z", path: "/z/1"),
            makeMismatch(ruleID: busyID, rulePath: "/z", path: "/z/2"),
        ]

        let groups = CELShadowMismatchGrouping.groups(mismatches)

        #expect(groups.map(\.rulePath) == ["/z", "/a"])
    }

    @Test("groups with equal counts are ordered by rule path")
    func ordersByPathWhenCountsMatch() {
        let mismatches = [
            makeMismatch(ruleID: UUID(), rulePath: "/b", path: "/b/1"),
            makeMismatch(ruleID: UUID(), rulePath: "/a", path: "/a/1"),
        ]

        let groups = CELShadowMismatchGrouping.groups(mismatches)

        #expect(groups.map(\.rulePath) == ["/a", "/b"])
    }

    @Test("groups with equal counts and equal rule paths are ordered by rule ID")
    func ordersByRuleIDWhenCountsAndPathsMatch() {
        let ruleIDs = (0..<6).map { _ in UUID() }
        let mismatches = ruleIDs.map { makeMismatch(ruleID: $0, rulePath: "/a", path: "/a/1") }

        let groups = CELShadowMismatchGrouping.groups(mismatches)

        #expect(groups.map(\.ruleID) == ruleIDs.sorted { $0.uuidString < $1.uuidString })
    }

    @Test("inside a group the newest mismatch comes first")
    func newestFirstInsideGroup() {
        let ruleID = UUID()
        let mismatches = [
            makeMismatch(ruleID: ruleID, rulePath: "/a", path: "/oldest"),
            makeMismatch(ruleID: ruleID, rulePath: "/a", path: "/middle"),
            makeMismatch(ruleID: ruleID, rulePath: "/a", path: "/newest"),
        ]

        let groups = CELShadowMismatchGrouping.groups(mismatches)

        #expect(groups.first?.mismatches.map(\.path) == ["/newest", "/middle", "/oldest"])
    }

    @Test("no mismatches give no groups")
    func emptyInputGivesNoGroups() {
        #expect(CELShadowMismatchGrouping.groups([]).isEmpty)
    }

    private func makeMismatch(ruleID: UUID, rulePath: String, path: String) -> CELShadowMismatch {
        CELShadowMismatch(
            timestamp: Date(timeIntervalSince1970: 0),
            correlationID: UUID(),
            ruleID: ruleID,
            rulePathPattern: rulePath,
            ruleSource: "user",
            currentDecisionKind: .allowed,
            celDecisionKind: .denied,
            celError: nil,
            operation: "open",
            accessKind: "read",
            path: path,
            secondaryPath: nil,
            processPath: "/bin/cat",
            processSignature: "",
            responsibleProcessPath: "unknown",
            responsibleProcessSignature: "unknown",
            celAppliesSource: nil,
            celEvaluationSource: "DENY"
        )
    }
}

@Suite("CELShadowEvaluationTime")
struct CELShadowEvaluationTimeTests {

    @Test("the mean is the total time divided by the evaluation count")
    func meanDividesTotalByCount() {
        let time = CELShadowEvaluationTime(evaluatedCount: 4, totalNanoseconds: 10_000)

        guard case .mean(let nanoseconds) = time else {
            Issue.record("expected a mean")
            return
        }
        #expect(nanoseconds == 2_500)
    }

    @Test("no evaluations give no mean")
    func zeroCountIsNotMeasured() {
        let time = CELShadowEvaluationTime(evaluatedCount: 0, totalNanoseconds: 0)

        guard case .notMeasured = time else {
            Issue.record("expected notMeasured")
            return
        }
    }

    @Test("the current engine mean uses the same division as the CEL mean")
    func currentEngineMeanDividesTotalByCount() {
        let time = CELShadowEvaluationTime(evaluatedCount: 5, totalNanoseconds: 12_500)

        guard case .mean(let nanoseconds) = time else {
            Issue.record("expected a mean")
            return
        }
        #expect(nanoseconds == 2_500)
    }

    @Test("a mean under one microsecond formats in nanoseconds")
    func formatsNanoseconds() {
        #expect(CELShadowEvaluationTime.mean(nanoseconds: 950).text == "950 ns")
    }

    @Test("a mean of one microsecond or more formats in microseconds with one decimal")
    func formatsMicroseconds() {
        #expect(CELShadowEvaluationTime.mean(nanoseconds: 412_900).text == "412.9 µs")
    }

    @Test("no measurement formats as a dash")
    func formatsNotMeasured() {
        #expect(CELShadowEvaluationTime.notMeasured.text == "—")
    }
}
