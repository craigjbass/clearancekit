//
//  CELShadowMismatchBufferTests.swift
//  clearancekitTests
//

import Foundation
import Testing

@Suite("CELShadowMismatchBuffer")
struct CELShadowMismatchBufferTests {
    @Test("an empty buffer returns an empty snapshot")
    func emptySnapshot() {
        #expect(CELShadowMismatchBuffer().snapshot().isEmpty)
    }

    @Test("a buffer below capacity returns every record oldest first")
    func belowCapacityKeepsOrder() {
        let buffer = CELShadowMismatchBuffer(capacity: 3)
        buffer.append(makeMismatch(path: "/0"))
        buffer.append(makeMismatch(path: "/1"))

        #expect(buffer.snapshot().map(\.path) == ["/0", "/1"])
    }

    @Test("501 appends keep the newest 500 in order")
    func overflowKeepsNewestInOrder() {
        let buffer = CELShadowMismatchBuffer()
        for index in 0..<501 {
            buffer.append(makeMismatch(path: "/\(index)"))
        }

        let paths = buffer.snapshot().map(\.path)

        #expect(paths.count == 500)
        #expect(paths == (1...500).map { "/\($0)" })
    }

    @Test("several wraps keep the newest records in order")
    func multipleWrapsKeepOrder() {
        let buffer = CELShadowMismatchBuffer(capacity: 3)
        for index in 0..<8 {
            buffer.append(makeMismatch(path: "/\(index)"))
        }

        #expect(buffer.snapshot().map(\.path) == ["/5", "/6", "/7"])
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
