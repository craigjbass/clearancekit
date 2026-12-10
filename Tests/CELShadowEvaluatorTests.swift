//
//  CELShadowEvaluatorTests.swift
//  clearancekitTests
//

import Foundation
import Testing
import os

@Suite("CELShadowEvaluator")
struct CELShadowEvaluatorTests {

    // MARK: - Fakes

    private final class FakeProcessTree: @unchecked Sendable, ProcessTreeProtocol {
        private struct Reads {
            var ancestorReads: [ProcessIdentity] = []
            var recordReads: [ProcessIdentity] = []
        }

        private let reads = OSAllocatedUnfairLock(initialState: Reads())
        private let recordsByIdentity: [ProcessIdentity: ProcessRecord]

        init(records: [ProcessRecord] = []) {
            self.recordsByIdentity = Dictionary(uniqueKeysWithValues: records.map { ($0.identity, $0) })
        }

        var ancestorReads: [ProcessIdentity] { reads.withLock { $0.ancestorReads } }
        var recordReads: [ProcessIdentity] { reads.withLock { $0.recordReads } }

        var ancestryAndRecordReadCount: Int {
            reads.withLock { $0.ancestorReads.count + $0.recordReads.count }
        }

        func insert(_ record: ProcessRecord) {}
        func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {}
        func remove(identity: ProcessIdentity) {}
        func contains(identity: ProcessIdentity) -> Bool { true }

        func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] {
            reads.withLock { $0.ancestorReads.append(identity) }
            return []
        }

        func record(of identity: ProcessIdentity) -> ProcessRecord? {
            reads.withLock { $0.recordReads.append(identity) }
            return recordsByIdentity[identity]
        }

        func allRecords() -> [ProcessRecord] { [] }
    }

    private struct FakeFailingExpression: CELCompiledExpression {
        let resultType = CELType.decision

        func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError> {
            .failure(.evaluationFailed("fake failure"))
        }
    }

    private final class FakeShadowFlag: @unchecked Sendable {
        private let enabled: OSAllocatedUnfairLock<Bool>

        init(enabled: Bool) {
            self.enabled = OSAllocatedUnfairLock(initialState: enabled)
        }

        var isEnabled: Bool { enabled.withLock { $0 } }

        func set(enabled isEnabled: Bool) {
            enabled.withLock { $0 = isEnabled }
        }
    }

    private final class FakeShadowObserver: @unchecked Sendable {
        private let mismatches = OSAllocatedUnfairLock(initialState: [CELShadowMismatch]())
        private let compileFailureReports = OSAllocatedUnfairLock(initialState: [[CELShadowCompileFailure]]())

        var recordedMismatches: [CELShadowMismatch] { mismatches.withLock { $0 } }
        var recordedCompileFailureReports: [[CELShadowCompileFailure]] { compileFailureReports.withLock { $0 } }

        func record(_ mismatch: CELShadowMismatch) {
            mismatches.withLock { $0.append(mismatch) }
        }

        func record(_ failures: [CELShadowCompileFailure]) {
            compileFailureReports.withLock { $0.append(failures) }
        }
    }

    // MARK: - Helpers

    private static let protectedPath = "/protected"
    private static let allowedProcessPath = "/usr/bin/allowed"

    private struct Harness {
        let evaluator: CELShadowEvaluator
        let processTree: FakeProcessTree
        let buffer: CELShadowMismatchBuffer
        let observer: FakeShadowObserver
        let queue: DispatchQueue

        func submitAndDrain(_ submission: CELShadowSubmission) {
            evaluator.submit(submission)
            evaluator.waitForPendingWork()
        }
    }

    private func makeHarness(
        enabled: Bool = true,
        flag: FakeShadowFlag? = nil,
        compileRule: @escaping @Sendable (FAARule) -> Result<CELRule, CELError> = FAARuleTranslator.compile,
        queueCapacity: Int = 256,
        processTree: FakeProcessTree = FakeProcessTree()
    ) -> Harness {
        let buffer = CELShadowMismatchBuffer()
        let observer = FakeShadowObserver()
        let shadowFlag = flag ?? FakeShadowFlag(enabled: enabled)
        let queue = DispatchQueue(label: "test.cel-shadow")
        let evaluator = CELShadowEvaluator(
            processTree: processTree,
            enabledProvider: { shadowFlag.isEnabled },
            buffer: buffer,
            onMismatch: { observer.record($0) },
            onCompileFailures: { observer.record($0) },
            compileRule: compileRule,
            queueCapacity: queueCapacity,
            queue: queue
        )
        return Harness(evaluator: evaluator, processTree: processTree, buffer: buffer, observer: observer, queue: queue)
    }

    private func protectingRule(id: UUID = UUID(), allowedProcessPaths: [String] = [allowedProcessPath]) -> FAARule {
        FAARule(id: id, protectedPathPrefix: Self.protectedPath, allowedProcessPaths: allowedProcessPaths)
    }

    private static let processIdentity = ProcessIdentity(pid: 100, pidVersion: 1)

    private func submission(
        rules: [FAARule],
        path: String = "\(protectedPath)/file",
        responsibleIdentity: ProcessIdentity = processIdentity
    ) -> CELShadowSubmission {
        CELShadowSubmission(event: fileAuthEvent(path: path, responsibleIdentity: responsibleIdentity), policy: .currentEngine(rules))
    }

    private func fileAuthEvent(path: String, responsibleIdentity: ProcessIdentity) -> FileAuthEvent {
        FileAuthEvent(
            correlationID: UUID(),
            operation: .open,
            accessKind: .write,
            path: path,
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: Self.processIdentity,
            responsibleIdentity: responsibleIdentity,
            processID: 100,
            parentPID: 1,
            parentPIDVersion: 0,
            processPath: "/usr/bin/test",
            teamID: "",
            signingID: "",
            uid: 501,
            gid: 20,
            ttyPath: nil,
            deadline: 0,
            respond: { _, _ in }
        )
    }

    private static func compileAlwaysAllow(_ rule: FAARule) -> Result<CELRule, CELError> {
        CELCompiler.compile("ALLOW", expecting: .decision).map { celRule(for: rule, evaluation: $0) }
    }

    private static func compileAlwaysFailing(_ rule: FAARule) -> Result<CELRule, CELError> {
        CELCompiler.compile("DENY", expecting: .decision).map { compiled in
            let failing = CELCompiledProgram(
                expression: FakeFailingExpression(),
                analysis: compiled.analysis,
                responsibleRead: compiled.responsibleRead,
                cost: compiled.cost,
                source: compiled.source,
                stringConstants: compiled.stringConstants
            )
            return celRule(for: rule, evaluation: failing)
        }
    }

    private static func compileFailing(_ rule: FAARule) -> Result<CELRule, CELError> {
        .failure(.unknownIdentifier("fake", CELSourceLocation(offset: 0, line: 1, column: 1)))
    }

    private static func celRule(for rule: FAARule, evaluation: CELCompiledProgram) -> CELRule {
        CELRule(
            id: rule.id,
            source: rule.source,
            title: rule.protectedPathPrefix,
            appliesPath: rule.protectedPathPrefix,
            doubleStarParentMatching: rule.doubleStarParentMatching,
            appliesCondition: nil,
            evaluation: evaluation,
            authorizationSessionDuration: rule.authorizationSessionDuration
        )
    }

    // MARK: - Tests

    @Test("a matching decision writes no mismatch and counts one evaluation")
    func matchingDecision() {
        let harness = makeHarness()

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        #expect(harness.buffer.snapshot().isEmpty)
        #expect(harness.observer.recordedMismatches.isEmpty)
        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 1)
        #expect(harness.evaluator.shadowMetrics().shadowMismatchCount == 0)
    }

    @Test("both engines' times are totalled and the active rule count is the submitted rule count")
    func engineTimesAndActiveRuleCount() {
        let harness = makeHarness()

        harness.submitAndDrain(submission(rules: [protectingRule(), protectingRule()]))

        let metrics = harness.evaluator.shadowMetrics()
        #expect(metrics.shadowEvaluationNanoseconds > 0)
        #expect(metrics.currentEngineEvaluationNanoseconds > 0)
        #expect(metrics.activeRuleCount == 2)
    }

    @Test("a different decision writes one mismatch to the buffer and calls onMismatch")
    func differentDecision() {
        let harness = makeHarness(compileRule: Self.compileAlwaysAllow)
        let rule = protectingRule()

        harness.submitAndDrain(submission(rules: [rule]))

        let mismatches = harness.buffer.snapshot()
        #expect(mismatches.count == 1)
        #expect(mismatches.first?.ruleID == rule.id)
        #expect(mismatches.first?.currentDecisionKind == .denied)
        #expect(mismatches.first?.celDecisionKind == .allowed)
        #expect(mismatches.first?.celEvaluationSource == "ALLOW")
        #expect(harness.observer.recordedMismatches.count == 1)
        #expect(harness.evaluator.shadowMetrics().shadowMismatchCount == 1)
        #expect(harness.evaluator.shadowMetrics().shadowErrorCount == 0)
    }

    @Test("a CEL evaluation error counts as a mismatch of kind error")
    func evaluationError() {
        let harness = makeHarness(compileRule: Self.compileAlwaysFailing)

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        let mismatches = harness.buffer.snapshot()
        #expect(mismatches.count == 1)
        #expect(mismatches.first?.celDecisionKind == .error)
        #expect(mismatches.first?.celError != nil)
        #expect(harness.evaluator.shadowMetrics().shadowErrorCount == 1)
        #expect(harness.evaluator.shadowMetrics().shadowMismatchCount == 1)
    }

    @Test("a submission whose paths no rule covers is not evaluated and not counted")
    func noRuleAppliesSubmission() {
        let harness = makeHarness(compileRule: Self.compileAlwaysAllow)

        harness.submitAndDrain(submission(rules: [protectingRule()], path: "/unprotected/file"))

        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 0)
        #expect(harness.processTree.ancestryAndRecordReadCount == 0)
        #expect(harness.buffer.snapshot().isEmpty)
    }

    @Test("flag off means no evaluation and no ancestry read")
    func flagOff() {
        let harness = makeHarness(enabled: false, compileRule: Self.compileAlwaysAllow)

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        #expect(harness.processTree.ancestryAndRecordReadCount == 0)
        #expect(harness.buffer.snapshot().isEmpty)
        #expect(harness.observer.recordedCompileFailureReports.isEmpty)
        #expect(harness.evaluator.shadowMetrics() == .zero)
    }

    @Test("a full queue drops the submission and counts the drop")
    func fullQueue() {
        let harness = makeHarness(queueCapacity: 1)
        let rules = [protectingRule()]

        harness.queue.suspend()
        harness.evaluator.submit(submission(rules: rules))
        harness.evaluator.submit(submission(rules: rules))
        #expect(harness.evaluator.shadowMetrics().shadowDropCount == 1)
        harness.queue.resume()
        harness.evaluator.waitForPendingWork()

        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 1)
    }

    @Test("a rule that fails to compile is reported once per rule array and is left out of the CEL policy")
    func compileFailure() {
        let failingRule = protectingRule()
        let harness = makeHarness(compileRule: { rule in
            guard rule.id == failingRule.id else { return FAARuleTranslator.compile(rule) }
            return .failure(.unknownIdentifier("fake", CELSourceLocation(offset: 0, line: 1, column: 1)))
        })
        let rules = [failingRule]

        harness.submitAndDrain(submission(rules: rules))
        harness.submitAndDrain(submission(rules: rules))

        let reports = harness.observer.recordedCompileFailureReports
        #expect(reports.count == 1)
        #expect(reports.first?.map(\.ruleID) == [failingRule.id])
        #expect(reports.first?.first?.stage == .typeCheck)
        #expect(harness.evaluator.compileFailures().map(\.ruleID) == [failingRule.id])
        #expect(harness.evaluator.shadowMetrics().shadowCompileFailureCount == 1)
        #expect(harness.buffer.snapshot().map(\.celDecisionKind) == Array(repeating: CELShadowDecisionKind.noRuleApplies, count: 2))
    }

    @Test("a mismatch on a rule that failed to compile stores no CEL source")
    func mismatchOnFailedRuleHasNoSource() {
        let harness = makeHarness(compileRule: Self.compileFailing)

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        let mismatches = harness.buffer.snapshot()
        #expect(mismatches.count == 1)
        #expect(mismatches.first?.celEvaluationSource == nil)
        #expect(mismatches.first?.celAppliesSource == nil)
    }

    @Test("a mismatch stores a long CEL source truncated to the limit with the truncation marker")
    func mismatchTruncatesLongSource() throws {
        let longSource = String(repeating: "a", count: CELShadowMismatch.maximumSourceLength + 1)
        let harness = makeHarness(compileRule: { rule in
            CELCompiler.compile("ALLOW", expecting: .decision).map { compiled in
                let longProgram = CELCompiledProgram(
                    expression: compiled.expression,
                    analysis: compiled.analysis,
                    responsibleRead: compiled.responsibleRead,
                    cost: compiled.cost,
                    source: longSource,
                    stringConstants: compiled.stringConstants
                )
                return Self.celRule(for: rule, evaluation: longProgram)
            }
        })

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        let source = try #require(harness.buffer.snapshot().first?.celEvaluationSource)
        let expected = "\(String(repeating: "a", count: CELShadowMismatch.maximumSourceLength))\(CELShadowMismatch.sourceTruncationMarker)"
        #expect(source == expected)
    }

    @Test("a rule with a lexer or parser error is reported with the parse stage", arguments: [
        CELError.unexpectedCharacter("#", CELSourceLocation(offset: 0, line: 1, column: 1)),
        CELError.unexpectedToken(.trueLiteral, CELSourceLocation(offset: 0, line: 1, column: 1)),
    ])
    func parseFailure(error: CELError) {
        let harness = makeHarness(compileRule: { _ in .failure(error) })

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        #expect(harness.evaluator.compileFailures().map(\.stage) == [.parse])
    }

    @Test("a rule over the cost limit is reported with the costLimit stage")
    func costLimitFailure() {
        let harness = makeHarness(compileRule: { _ in
            .failure(.costLimitExceeded(CELCost(fixed: 2, perAncestor: 0), CELCostLimit(fixed: 1, perAncestor: 0)))
        })

        harness.submitAndDrain(submission(rules: [protectingRule()]))

        #expect(harness.evaluator.compileFailures().map(\.stage) == [.costLimit])
    }

    @Test("both engines use the rules carried in the submission, not the current rules")
    func rulesFromSubmission() {
        let harness = makeHarness()
        let ruleArrayA = [protectingRule(allowedProcessPaths: [Self.allowedProcessPath])]
        let ruleArrayB = [protectingRule(allowedProcessPaths: ["/usr/bin/test"])]

        harness.queue.suspend()
        harness.evaluator.submit(submission(rules: ruleArrayA))
        harness.evaluator.submit(submission(rules: ruleArrayB))
        harness.queue.resume()
        harness.evaluator.waitForPendingWork()

        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 2)
        #expect(harness.buffer.snapshot().isEmpty)
    }

    @Test("submissions that alternate between two rule arrays report compile failures once per array")
    func alternatingRuleArrays() {
        let harness = makeHarness(compileRule: Self.compileFailing)
        let ruleArrayA = [protectingRule()]
        let ruleArrayB = [protectingRule()]

        for rules in [ruleArrayA, ruleArrayB, ruleArrayA, ruleArrayB] {
            harness.submitAndDrain(submission(rules: rules))
        }

        let reports = harness.observer.recordedCompileFailureReports
        #expect(reports.map { $0.map(\.ruleID) } == [ruleArrayA.map(\.id), ruleArrayB.map(\.id)])
        #expect(harness.evaluator.compileFailures().map(\.ruleID) == ruleArrayB.map(\.id))
        #expect(harness.evaluator.shadowMetrics().shadowCompileFailureCount == 1)
    }

    @Test("a policy change reports compile failures without a submission, and a later submission of the same rules does not report again")
    func policyChangedReports() {
        let harness = makeHarness(compileRule: Self.compileFailing)
        let rules = [protectingRule()]

        harness.evaluator.policyChanged(rules)
        harness.evaluator.waitForPendingWork()
        #expect(harness.observer.recordedCompileFailureReports.count == 1)
        #expect(harness.evaluator.compileFailures().map(\.ruleID) == rules.map(\.id))

        harness.submitAndDrain(submission(rules: rules))

        #expect(harness.observer.recordedCompileFailureReports.count == 1)
    }

    @Test("a late submission of an older rule array after a policy change does not replace the reported failures")
    func lateSubmissionAfterPolicyChange() {
        let harness = makeHarness(compileRule: Self.compileFailing)
        let olderRules = [protectingRule()]
        let currentRules = [protectingRule()]

        harness.evaluator.policyChanged(currentRules)
        harness.evaluator.waitForPendingWork()
        harness.submitAndDrain(submission(rules: olderRules))

        #expect(harness.observer.recordedCompileFailureReports.count == 1)
        #expect(harness.evaluator.compileFailures().map(\.ruleID) == currentRules.map(\.id))
    }

    @Test("a policy change with the flag off compiles nothing")
    func policyChangedFlagOff() {
        let harness = makeHarness(enabled: false, compileRule: Self.compileFailing)

        harness.evaluator.policyChanged([protectingRule()])
        harness.evaluator.waitForPendingWork()

        #expect(harness.observer.recordedCompileFailureReports.isEmpty)
        #expect(harness.evaluator.compileFailures().isEmpty)
    }

    @Test("a submission with a known responsible process reads each ancestry and the responsible record one time")
    func responsibleReadsOnce() {
        let responsibleIdentity = ProcessIdentity(pid: 200, pidVersion: 1)
        let responsibleRecord = ProcessRecord(
            identity: responsibleIdentity,
            parentIdentity: ProcessIdentity(pid: 1, pidVersion: 1),
            path: "/Applications/Host.app/Contents/MacOS/Host",
            teamID: "HOSTTEAM",
            signingID: "com.example.host",
            uid: 501,
            gid: 20
        )
        let processTree = FakeProcessTree(records: [responsibleRecord])
        let harness = makeHarness(processTree: processTree)

        harness.submitAndDrain(submission(rules: [protectingRule()], responsibleIdentity: responsibleIdentity))

        #expect(processTree.ancestorReads == [Self.processIdentity, responsibleIdentity])
        #expect(processTree.recordReads == [responsibleIdentity])
    }

    @Test("with the CEL engine an event that only a CEL rule covers counts as CEL only and writes no mismatch")
    func celOnlyEventCountsAsCELOnly() {
        let harness = makeHarness()
        let celOnly = CELRuleDefinition(
            id: UUID(),
            title: "CEL only",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/cel-only",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
        let deciding = CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [protectingRule()],
            userCELRules: [celOnly]
        ))

        harness.submitAndDrain(CELShadowSubmission(
            event: fileAuthEvent(path: "/cel-only/file", responsibleIdentity: Self.processIdentity),
            policy: .cel(deciding)
        ))

        #expect(harness.evaluator.shadowMetrics().shadowCELOnlyCount == 1)
        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 0)
        #expect(harness.buffer.snapshot().isEmpty)
    }

    @Test("with the CEL engine an event that an FAARule covers is compared over the FAARules")
    func celEngineComparesFAARuleEvents() {
        let harness = makeHarness()
        let deciding = CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [protectingRule()],
            userCELRules: []
        ))

        harness.submitAndDrain(CELShadowSubmission(
            event: fileAuthEvent(path: "\(Self.protectedPath)/file", responsibleIdentity: Self.processIdentity),
            policy: .cel(deciding)
        ))

        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 1)
        #expect(harness.evaluator.shadowMetrics().shadowCELOnlyCount == 0)
        #expect(harness.evaluator.shadowMetrics().activeRuleCount == 1)
    }

    @Test("an event that no rule of either engine covers counts nothing")
    func uncoveredEventCountsNothing() {
        let harness = makeHarness()

        harness.submitAndDrain(submission(rules: [protectingRule()], path: "/unprotected/file"))

        #expect(harness.evaluator.shadowMetrics().shadowCELOnlyCount == 0)
        #expect(harness.evaluator.shadowMetrics().shadowEvaluatedCount == 0)
    }

    @Test("a policy change while the flag is off lets the first submission after the flag turns on report its compile failures")
    func policyChangeWhileFlagOff() {
        let flag = FakeShadowFlag(enabled: true)
        let harness = makeHarness(flag: flag, compileRule: Self.compileFailing)
        let ruleArrayA = [protectingRule()]
        let ruleArrayB = [protectingRule()]

        harness.evaluator.policyChanged(ruleArrayA)
        harness.evaluator.waitForPendingWork()
        flag.set(enabled: false)
        harness.evaluator.policyChanged(ruleArrayB)
        harness.evaluator.waitForPendingWork()
        flag.set(enabled: true)
        harness.submitAndDrain(submission(rules: ruleArrayB))

        let reports = harness.observer.recordedCompileFailureReports
        #expect(reports.map { $0.map(\.ruleID) } == [ruleArrayA.map(\.id), ruleArrayB.map(\.id)])
        #expect(harness.evaluator.compileFailures().map(\.ruleID) == ruleArrayB.map(\.id))
    }
}
