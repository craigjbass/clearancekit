import Foundation
import Testing

@Suite("CEL rule test runner")
struct CELRuleTestRunnerTests {
    private static let launchdSigningID = "com.apple.xpc.launchd"

    private struct FakeFailingExpression: CELCompiledExpression {
        let error: CELError
        let resultType = CELType.decision

        func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError> {
            .failure(error)
        }
    }

    private func compiledRule(appliesCondition: String? = nil, evaluation: String) throws -> CELRule {
        let definition = CELRuleDefinition(
            id: UUID(),
            title: "Runner rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/etc/pam.d",
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: 300,
            tests: []
        )
        return try CELRuleDefinitionCompiler.compile(definition, source: .user).get()
    }

    private func ancestor(signingID: String) -> CELRuleTestAncestor {
        CELRuleTestAncestor(path: "/sbin/ancestor", teamID: "", signingID: signingID)
    }

    private func process(ancestors: [CELRuleTestAncestor] = []) -> CELRuleTestProcess {
        CELRuleTestProcess(path: "/usr/bin/tool", teamID: "TEAMID0001", signingID: "com.example.tool", ancestors: ancestors)
    }

    private func testCase(
        path: String = "/etc/pam.d/sudo",
        access: CELRuleTestAccess = .read,
        process: CELRuleTestProcess? = nil,
        responsible: CELRuleTestProcess? = nil,
        expected: CELRuleTestOutcome
    ) -> CELRuleTestCase {
        CELRuleTestCase(
            name: nil,
            event: CELRuleTestEvent(path: path, access: access, operation: .open),
            process: process ?? self.process(),
            responsible: responsible,
            expected: expected
        )
    }

    @Test("an ALLOW evaluation passes a test that expects allow")
    func allowPasses() throws {
        let rule = try compiledRule(evaluation: "ALLOW")
        #expect(CELRuleTestRunner.run([testCase(expected: .allow)], against: rule) == [.passed])
    }

    @Test("a DENY evaluation passes a test that expects deny")
    func denyPasses() throws {
        let rule = try compiledRule(evaluation: "DENY")
        #expect(CELRuleTestRunner.run([testCase(expected: .deny)], against: rule) == [.passed])
    }

    @Test("a REQUIRE_AUTHORIZATION evaluation passes a test that expects requireAuthorization")
    func requireAuthorizationPasses() throws {
        let rule = try compiledRule(evaluation: "REQUIRE_AUTHORIZATION")
        #expect(CELRuleTestRunner.run([testCase(expected: .requireAuthorization)], against: rule) == [.passed])
    }

    @Test("an event path outside applies.path passes a test that expects notApplicable")
    func pathOutsideAppliesPathIsNotApplicable() throws {
        let rule = try compiledRule(evaluation: "DENY")
        let results = CELRuleTestRunner.run([testCase(path: "/var/log/system.log", expected: .notApplicable)], against: rule)
        #expect(results == [.passed])
    }

    @Test("a READ event fails the applies condition access == WRITE and gives notApplicable")
    func readEventFailsWriteCondition() throws {
        let rule = try compiledRule(appliesCondition: "access == WRITE", evaluation: "DENY")
        let results = CELRuleTestRunner.run([testCase(access: .read, expected: .notApplicable)], against: rule)
        #expect(results == [.passed])
    }

    @Test("a different actual outcome fails with the actual outcome")
    func differentOutcomeFails() throws {
        let rule = try compiledRule(evaluation: "DENY")
        #expect(CELRuleTestRunner.run([testCase(expected: .allow)], against: rule) == [.failed(actual: .deny)])
    }

    @Test("an evaluation error from the expression is a run failure")
    func evaluationErrorIsRunFailure() throws {
        let nullResponsibleError = CELError.evaluationFailed("responsible process is null")
        let compiled = try CELCompiler.compile("DENY", expecting: .decision).get()
        let failing = CELCompiledProgram(
            expression: FakeFailingExpression(error: nullResponsibleError),
            analysis: compiled.analysis,
            responsibleRead: compiled.responsibleRead,
            cost: compiled.cost,
            source: compiled.source,
            stringConstants: compiled.stringConstants
        )
        let rule = CELRule(
            id: UUID(),
            source: .user,
            title: "Failing rule",
            appliesPath: "/etc/pam.d",
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: nil,
            evaluation: failing,
            authorizationSessionDuration: 300
        )
        #expect(CELRuleTestRunner.run([testCase(expected: .allow)], against: rule) == [.runFailed(nullResponsibleError)])
    }

    @Test("comparing responsible to null with no responsible passes")
    func nullResponsibleComparisonPasses() throws {
        let rule = try compiledRule(evaluation: "responsible == null ? ALLOW : DENY")
        #expect(CELRuleTestRunner.run([testCase(expected: .allow)], against: rule) == [.passed])
    }

    @Test("a process ancestor makes process.ancestors.exists hold")
    func processAncestorMatches() throws {
        let rule = try compiledRule(evaluation: "process.ancestors.exists(a, a.signing_id == '\(Self.launchdSigningID)') ? ALLOW : DENY")
        let withAncestor = testCase(process: process(ancestors: [ancestor(signingID: Self.launchdSigningID)]), expected: .allow)
        let withoutAncestor = testCase(expected: .allow)
        let results = CELRuleTestRunner.run([withAncestor, withoutAncestor], against: rule)
        #expect(results == [.passed, .failed(actual: .deny)])
    }

    @Test("a responsible ancestor makes responsible.ancestors.exists hold")
    func responsibleAncestorMatches() throws {
        let rule = try compiledRule(evaluation: "responsible == null ? DENY : (responsible.ancestors.exists(a, a.signing_id == '\(Self.launchdSigningID)') ? ALLOW : DENY)")
        let withAncestor = testCase(
            responsible: process(ancestors: [ancestor(signingID: Self.launchdSigningID)]),
            expected: .allow
        )
        let withoutAncestor = testCase(responsible: process(), expected: .allow)
        let results = CELRuleTestRunner.run([withAncestor, withoutAncestor], against: rule)
        #expect(results == [.passed, .failed(actual: .deny)])
    }

    @Test("three test cases give three results in input order")
    func resultsKeepInputOrder() throws {
        let rule = try compiledRule(evaluation: "DENY")
        let results = CELRuleTestRunner.run(
            [testCase(expected: .deny), testCase(expected: .allow), testCase(path: "/tmp/x", expected: .notApplicable)],
            against: rule
        )
        #expect(results == [.passed, .failed(actual: .deny), .passed])
    }
}
