//
//  CELShadowMismatchAccumulatorTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CELShadowMismatchAccumulator")
struct CELShadowMismatchAccumulatorTests {

    @Test("a push waits until flush")
    func pushWaitsUntilFlush() {
        var accumulator = CELShadowMismatchAccumulator()

        accumulator.receivePush(makeMismatch(path: "/a"))
        #expect(accumulator.mismatches.isEmpty)

        let didChange = accumulator.flush()
        #expect(didChange)
        #expect(accumulator.mismatches.map(\.path) == ["/a"])
    }

    @Test("a flush with nothing pending reports no change")
    func flushWithNothingPendingReportsNoChange() {
        var accumulator = CELShadowMismatchAccumulator()

        let didChange = accumulator.flush()

        #expect(!didChange)
    }

    @Test("flush keeps the newest mismatches up to the limit")
    func flushKeepsNewest() {
        var accumulator = CELShadowMismatchAccumulator()
        let total = RetainedHistory.maximumCELShadowMismatches + 1
        for index in 0..<total { accumulator.receivePush(makeMismatch(path: "/\(index)")) }

        _ = accumulator.flush()

        #expect(accumulator.mismatches.count == RetainedHistory.maximumCELShadowMismatches)
        #expect(accumulator.mismatches.first?.path == "/1")
        #expect(accumulator.mismatches.last?.path == "/\(total - 1)")
    }

    @Test("a push that is also in the reply appears once")
    func duplicatePushIsRemoved() {
        var accumulator = CELShadowMismatchAccumulator()
        let shared = makeMismatch(path: "/shared")
        accumulator.beginRequested()
        accumulator.receivePush(shared)

        accumulator.receiveReply([makeMismatch(path: "/old"), shared])

        #expect(accumulator.mismatches.map(\.path) == ["/old", "/shared"])
    }

    @Test("a push that is not in the reply is added after it")
    func latePushIsKept() {
        var accumulator = CELShadowMismatchAccumulator()
        accumulator.beginRequested()
        accumulator.receivePush(makeMismatch(path: "/late"))

        accumulator.receiveReply([makeMismatch(path: "/old")])

        #expect(accumulator.mismatches.map(\.path) == ["/old", "/late"])
    }

    @Test("the reply and the held pushes keep the limit")
    func replyKeepsLimit() {
        var accumulator = CELShadowMismatchAccumulator()
        let full = (0..<RetainedHistory.maximumCELShadowMismatches).map { makeMismatch(path: "/\($0)") }
        accumulator.beginRequested()
        accumulator.receivePush(makeMismatch(path: "/late"))

        accumulator.receiveReply(full)

        #expect(accumulator.mismatches.count == RetainedHistory.maximumCELShadowMismatches)
        #expect(accumulator.mismatches.first?.path == "/1")
        #expect(accumulator.mismatches.last?.path == "/late")
    }

    @Test("pushes after the reply wait for flush")
    func pushAfterReplyWaits() {
        var accumulator = CELShadowMismatchAccumulator()
        accumulator.beginRequested()
        accumulator.receiveReply([])

        accumulator.receivePush(makeMismatch(path: "/a"))

        #expect(accumulator.mismatches.isEmpty)
        #expect(accumulator.pendingCount == 1)
    }

    @Test("an abandoned begin stops holding pushes")
    func abandonedBeginStopsHolding() {
        var accumulator = CELShadowMismatchAccumulator()
        accumulator.beginRequested()
        accumulator.abandonBegin()

        accumulator.receivePush(makeMismatch(path: "/a"))

        #expect(accumulator.pendingCount == 1)
    }

    private func makeMismatch(path: String) -> CELShadowMismatch {
        CELShadowMismatch(
            timestamp: Date(timeIntervalSince1970: 0),
            correlationID: UUID(),
            ruleID: UUID(),
            rulePathPattern: "/**",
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
