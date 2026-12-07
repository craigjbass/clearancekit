import Foundation
import Testing

@Suite("CEL policy")
struct CELPolicyTests {
    private static let editor = CELProcessFacts(path: "/Applications/Editor.app/Contents/MacOS/Editor", teamID: "EDITORTEAM", signingID: "com.example.editor")
    private static let sessionDuration: TimeInterval = 300

    private final class FakeAncestry {
        private(set) var readCount = 0

        func ancestors() -> [CELProcessFacts] {
            readCount += 1
            return [CELPolicyTests.editor]
        }
    }

    private struct FakeExpression: CELCompiledExpression {
        let resultType: CELType
        let outcome: Result<CELValue, CELError>

        func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError> {
            outcome
        }
    }

    private static let fakeFailure = CELError.evaluationFailed("fake failure")

    private func program(returning outcome: Result<CELValue, CELError>, from source: String, expecting type: CELType) throws -> CELCompiledProgram {
        let compiled = try CELCompiler.compile(source, expecting: type).get()
        return CELCompiledProgram(
            expression: FakeExpression(resultType: type, outcome: outcome),
            analysis: compiled.analysis,
            cost: compiled.cost,
            source: compiled.source,
            stringConstants: compiled.stringConstants
        )
    }

    private func rule(
        _ appliesPath: String,
        appliesCondition: CELCompiledProgram?,
        evaluation: CELCompiledProgram
    ) -> CELRule {
        CELRule(
            id: UUID(),
            source: .user,
            title: appliesPath,
            appliesPath: appliesPath,
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: Self.sessionDuration
        )
    }

    private func failingRule(_ appliesPath: String) throws -> CELRule {
        rule(appliesPath, appliesCondition: nil, evaluation: try program(returning: .failure(Self.fakeFailure), from: "DENY", expecting: .decision))
    }

    private func rule(
        _ appliesPath: String,
        appliesCondition: String? = nil,
        evaluation: String
    ) throws -> CELRule {
        CELRule(
            id: UUID(),
            source: .user,
            title: appliesPath,
            appliesPath: appliesPath,
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: try appliesCondition.map { try CELCompiler.compile($0, expecting: .bool).get() },
            evaluation: try CELCompiler.compile(evaluation, expecting: .decision).get(),
            authorizationSessionDuration: Self.sessionDuration
        )
    }

    private func request(
        path: String,
        secondaryPath: String? = nil,
        reach: OperationReach = .singlePath,
        access: CELAccessKind = .read,
        processAncestors: @escaping () -> [CELProcessFacts] = { [] }
    ) -> CELPolicyRequest {
        CELPolicyRequest(
            path: path,
            secondaryPath: secondaryPath,
            reach: reach,
            access: access,
            operation: "open",
            process: Self.editor,
            responsible: nil,
            processAncestors: processAncestors,
            responsibleAncestors: { [] }
        )
    }

    @Test("the more specific path rule wins")
    func moreSpecificPathRuleWins() throws {
        let broad = try rule("/etc", evaluation: "ALLOW")
        let specific = try rule("/etc/pam.d", evaluation: "DENY")
        let policy = CELPolicy(rules: [broad, specific])

        let decision = policy.decide(request(path: "/etc/pam.d/sudo"))

        #expect(decision == .decided(.deny, ruleID: specific.id))
    }

    @Test("on equal specificity a rule with an applies condition comes first, then source order")
    func equalSpecificityOrdersByAppliesConditionThenSourceOrder() throws {
        let unconditional = try rule("/etc/pam.d", evaluation: "ALLOW")
        let conditional = try rule("/etc/pam.d", appliesCondition: "access == WRITE", evaluation: "DENY")
        let laterUnconditional = try rule("/etc/pam.d", evaluation: "REQUIRE_AUTHORIZATION")

        let conditionFirst = CELPolicy(rules: [unconditional, conditional]).decide(request(path: "/etc/pam.d/sudo", access: .write))
        let sourceOrder = CELPolicy(rules: [unconditional, laterUnconditional]).decide(request(path: "/etc/pam.d/sudo"))

        #expect(conditionFirst == .decided(.deny, ruleID: conditional.id))
        #expect(sourceOrder == .decided(.allow, ruleID: unconditional.id))
    }

    @Test("a false applies condition passes to the next rule")
    func falseAppliesConditionPassesToNextRule() throws {
        let unconditional = try rule("/etc/pam.d", evaluation: "ALLOW")
        let conditional = try rule("/etc/pam.d", appliesCondition: "access == WRITE", evaluation: "DENY")
        let policy = CELPolicy(rules: [unconditional, conditional])

        let decision = policy.decide(request(path: "/etc/pam.d/sudo", access: .read))

        #expect(decision == .decided(.allow, ruleID: unconditional.id))
    }

    @Test("no matching path gives noRuleApplies")
    func noMatchingPathGivesNoRuleApplies() throws {
        let policy = CELPolicy(rules: [try rule("/etc/pam.d", evaluation: "DENY")])

        let decision = policy.decide(request(path: "/etc/hosts"))

        #expect(decision == .noRuleApplies)
    }

    @Test("a secondary path uses the more restrictive decision")
    func secondaryPathUsesMoreRestrictiveDecision() throws {
        let allowRule = try rule("/allow", evaluation: "ALLOW")
        let authorizationRule = try rule("/authorize", evaluation: "REQUIRE_AUTHORIZATION")
        let denyRule = try rule("/deny", evaluation: "DENY")
        let policy = CELPolicy(rules: [allowRule, authorizationRule, denyRule])

        let allowThenAuthorization = policy.decide(request(path: "/allow/a", secondaryPath: "/authorize/b"))
        let denyThenAuthorization = policy.decide(request(path: "/deny/a", secondaryPath: "/authorize/b"))
        let unprotectedThenAllow = policy.decide(request(path: "/other/a", secondaryPath: "/allow/b"))
        let allowThenUnprotected = policy.decide(request(path: "/allow/a", secondaryPath: "/other/b"))

        #expect(allowThenAuthorization == .decided(.requireAuthorization, ruleID: authorizationRule.id))
        #expect(denyThenAuthorization == .decided(.deny, ruleID: denyRule.id))
        #expect(unprotectedThenAllow == .noRuleApplies)
        #expect(allowThenUnprotected == .decided(.allow, ruleID: allowRule.id))
    }

    @Test("two authorization decisions keep the first rule ID")
    func twoAuthorizationDecisionsKeepFirstRuleID() throws {
        let first = try rule("/first", evaluation: "REQUIRE_AUTHORIZATION")
        let second = try rule("/second", evaluation: "REQUIRE_AUTHORIZATION")
        let policy = CELPolicy(rules: [first, second])

        let decision = policy.decide(request(path: "/first/a", secondaryPath: "/second/b"))

        #expect(decision == .decided(.requireAuthorization, ruleID: first.id))
    }

    @Test("a failed or deny decision on the primary path is kept over a failed or deny secondary decision")
    func primaryFailedOrDenyIsKept() throws {
        let denyRule = try rule("/deny", evaluation: "DENY")
        let failing = try failingRule("/failing")
        let policy = CELPolicy(rules: [denyRule, failing])

        let denyThenFailed = policy.decide(request(path: "/deny/a", secondaryPath: "/failing/b"))
        let failedThenDeny = policy.decide(request(path: "/failing/a", secondaryPath: "/deny/b"))

        #expect(denyThenFailed == .decided(.deny, ruleID: denyRule.id))
        #expect(failedThenDeny == .failed(Self.fakeFailure, ruleID: failing.id))
    }

    @Test("a failed decision beats an authorization or allow decision")
    func failedBeatsAuthorizationAndAllow() throws {
        let authorizationRule = try rule("/authorize", evaluation: "REQUIRE_AUTHORIZATION")
        let failing = try failingRule("/failing")
        let policy = CELPolicy(rules: [authorizationRule, failing])

        let decision = policy.decide(request(path: "/authorize/a", secondaryPath: "/failing/b"))

        #expect(decision == .failed(Self.fakeFailure, ruleID: failing.id))
    }

    @Test("subtree reach folds the rules beneath from the first rule in source order")
    func subtreeReachFoldsRulesBeneathFromFirstRule() throws {
        let firstAuthorization = try rule("/Users/me/b", evaluation: "REQUIRE_AUTHORIZATION")
        let secondAuthorization = try rule("/Users/me/a", evaluation: "REQUIRE_AUTHORIZATION")
        let policy = CELPolicy(rules: [firstAuthorization, secondAuthorization])

        let decision = policy.decide(request(path: "/Users/me", reach: .subtree))

        #expect(decision == .decided(.requireAuthorization, ruleID: firstAuthorization.id))
    }

    @Test("subtree reach keeps noRuleApplies on the path over an allow decision beneath")
    func subtreeReachKeepsNoRuleAppliesOverAllowBeneath() throws {
        let beneath = try rule("/Users/me/a", evaluation: "ALLOW")
        let policy = CELPolicy(rules: [beneath])

        let decision = policy.decide(request(path: "/Users/me", reach: .subtree))

        #expect(decision == .noRuleApplies)
    }

    @Test("subtree reach evaluates rules beneath the path with access WRITE")
    func subtreeReachEvaluatesRulesBeneathWithWriteAccess() throws {
        let beneath = try rule("/Users/me/secret", appliesCondition: "access == WRITE", evaluation: "access == WRITE ? DENY : ALLOW")
        let policy = CELPolicy(rules: [beneath])

        let subtree = policy.decide(request(path: "/Users/me", reach: .subtree, access: .read))
        let singlePath = policy.decide(request(path: "/Users/me", reach: .singlePath, access: .read))

        #expect(subtree == .decided(.deny, ruleID: beneath.id))
        #expect(singlePath == .noRuleApplies)
    }

    @Test("ancestry is read at most one time for each decide call across all passes")
    func ancestryIsReadOnceAcrossPasses() throws {
        let readsAncestry = "process.ancestors.exists(a, a.team_id == \"EDITORTEAM\") ? ALLOW : DENY"
        let primaryRule = try rule("/primary", evaluation: readsAncestry)
        let secondaryRule = try rule("/secondary", evaluation: readsAncestry)
        let beneathRule = try rule("/primary/inner/secret", evaluation: readsAncestry)
        let policy = CELPolicy(rules: [primaryRule, secondaryRule, beneathRule])
        let ancestry = FakeAncestry()

        _ = policy.decide(request(path: "/primary/inner", secondaryPath: "/secondary/b", reach: .subtree, processAncestors: ancestry.ancestors))

        #expect(ancestry.readCount == 1)
    }

    @Test("an evaluation error gives failed with the rule ID")
    func evaluationErrorGivesFailedWithRuleID() throws {
        let failing = try failingRule("/etc")
        let policy = CELPolicy(rules: [failing])

        let decision = policy.decide(request(path: "/etc/hosts"))

        #expect(decision == .failed(Self.fakeFailure, ruleID: failing.id))
    }

    @Test("an applies condition error gives failed and does not pass to the next rule")
    func appliesConditionErrorGivesFailed() throws {
        let failingCondition = rule(
            "/etc",
            appliesCondition: try program(returning: .failure(Self.fakeFailure), from: "access == WRITE", expecting: .bool),
            evaluation: try CELCompiler.compile("ALLOW", expecting: .decision).get()
        )
        let fallback = try rule("/etc", evaluation: "ALLOW")
        let policy = CELPolicy(rules: [failingCondition, fallback])

        let decision = policy.decide(request(path: "/etc/hosts"))

        #expect(decision == .failed(Self.fakeFailure, ruleID: failingCondition.id))
    }

    @Test("an evaluation that returns a value that is not a decision gives failed with the rule ID")
    func nonDecisionEvaluationGivesFailed() throws {
        let stringRule = rule("/etc", appliesCondition: nil, evaluation: try program(returning: .success(.string("ALLOW")), from: "DENY", expecting: .decision))
        let policy = CELPolicy(rules: [stringRule])

        let decision = policy.decide(request(path: "/etc/hosts"))

        guard case .failed(.evaluationFailed, let ruleID) = decision else {
            Issue.record("expected an evaluation failure, got \(decision)")
            return
        }
        #expect(ruleID == stringRule.id)
    }

    @Test("an applies condition that returns a value that is not a bool gives failed with the rule ID")
    func nonBoolAppliesConditionGivesFailed() throws {
        let stringCondition = rule(
            "/etc",
            appliesCondition: try program(returning: .success(.string("true")), from: "access == WRITE", expecting: .bool),
            evaluation: try CELCompiler.compile("ALLOW", expecting: .decision).get()
        )
        let policy = CELPolicy(rules: [stringCondition])

        let decision = policy.decide(request(path: "/etc/hosts"))

        guard case .failed(.evaluationFailed, let ruleID) = decision else {
            Issue.record("expected an evaluation failure, got \(decision)")
            return
        }
        #expect(ruleID == stringCondition.id)
    }
}
