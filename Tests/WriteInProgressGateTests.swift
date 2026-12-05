//
//  WriteInProgressGateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("WriteInProgressGate")
@MainActor
struct WriteInProgressGateTests {

    @Test("runs the write when no write is in progress")
    func runsWriteWhenIdle() async {
        let gate = WriteInProgressGate()
        var writes = 0

        await gate.run { writes += 1 }

        #expect(writes == 1)
    }

    @Test("is not writing before and after a write")
    func isNotWritingAfterWrite() async {
        let gate = WriteInProgressGate()
        #expect(gate.isWriting == false)

        await gate.run {}

        #expect(gate.isWriting == false)
    }

    @Test("is writing while the write runs")
    func isWritingDuringWrite() async {
        let gate = WriteInProgressGate()
        var isWritingDuringWrite = false

        await gate.run { isWritingDuringWrite = gate.isWriting }

        #expect(isWritingDuringWrite)
    }

    @Test("ignores a second write while the first write runs")
    func ignoresSecondWriteDuringFirst() async {
        let gate = WriteInProgressGate()
        let firstWrite = FakePausedWrite()
        var secondWriteRan = false

        let first = Task { await gate.run { await firstWrite.waitUntilResumed() } }
        await firstWrite.waitUntilStarted()
        await gate.run { secondWriteRan = true }
        firstWrite.resume()
        await first.value

        #expect(secondWriteRan == false)
        #expect(gate.isWriting == false)
    }

    @Test("runs a new write after the first write ends")
    func runsWriteAfterFirstEnds() async {
        let gate = WriteInProgressGate()
        var writes = 0

        await gate.run { writes += 1 }
        await gate.run { writes += 1 }

        #expect(writes == 2)
    }

    @MainActor
    private final class FakePausedWrite {
        private var resumeContinuation: CheckedContinuation<Void, Never>?
        private var startedContinuation: CheckedContinuation<Void, Never>?
        private var hasStarted = false

        func waitUntilResumed() async {
            hasStarted = true
            startedContinuation?.resume()
            startedContinuation = nil
            await withCheckedContinuation { resumeContinuation = $0 }
        }

        func waitUntilStarted() async {
            guard !hasStarted else { return }
            await withCheckedContinuation { startedContinuation = $0 }
        }

        func resume() {
            resumeContinuation?.resume()
            resumeContinuation = nil
        }
    }
}
