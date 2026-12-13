import Foundation
import Testing

@Suite("CEL policy")
struct CELPolicyTests {
    private static let editor = CELProcessFacts(path: "/Applications/Editor.app/Contents/MacOS/Editor", teamID: "EDITORTEAM", signingID: "com.example.editor")
    private static let host = CELProcessFacts(path: "/Applications/Host.app/Contents/MacOS/Host", teamID: "HOSTTEAM01", signingID: "com.example.host")
    private static let sessionDuration: TimeInterval = 300
    private static let readsResponsible = "responsible == null ? DENY : (responsible.team_id == \"HOSTTEAM01\" ? ALLOW : DENY)"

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
            responsibleRead: compiled.responsibleRead,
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
        evaluation: String,
        sessionDuration: TimeInterval = CELPolicyTests.sessionDuration
    ) throws -> CELRule {
        CELRule(
            id: UUID(),
            source: .user,
            title: appliesPath,
            appliesPath: appliesPath,
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: try appliesCondition.map { try CELCompiler.compile($0, expecting: .bool).get() },
            evaluation: try CELCompiler.compile(evaluation, expecting: .decision).get(),
            authorizationSessionDuration: sessionDuration
        )
    }

    private func verdict(of decision: CELPolicyDecision) throws -> CELRuleVerdict {
        guard case .decided(let verdict) = decision else {
            throw CELPolicyTestFailure.notDecided(decision)
        }
        return verdict
    }

    private enum CELPolicyTestFailure: Error {
        case notDecided(CELPolicyDecision)
    }

    private func request(
        path: String,
        secondaryPath: String? = nil,
        reach: OperationReach = .singlePath,
        access: CELAccessKind = .read,
        responsible: CELProcessFacts? = nil,
        processAncestors: @escaping () -> [CELProcessFacts] = { [] }
    ) -> CELPolicyRequest {
        CELPolicyRequest(
            path: path,
            secondaryPath: secondaryPath,
            reach: reach,
            access: access,
            operation: "open",
            process: Self.editor,
            responsible: { responsible },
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

        #expect(decision.summary == .decided(.deny, ruleID: specific.id))
    }

    @Test("on equal specificity a rule with an applies condition comes first, then source order")
    func equalSpecificityOrdersByAppliesConditionThenSourceOrder() throws {
        let unconditional = try rule("/etc/pam.d", evaluation: "ALLOW")
        let conditional = try rule("/etc/pam.d", appliesCondition: "access == WRITE", evaluation: "DENY")
        let laterUnconditional = try rule("/etc/pam.d", evaluation: "REQUIRE_AUTHORIZATION")

        let conditionFirst = CELPolicy(rules: [unconditional, conditional]).decide(request(path: "/etc/pam.d/sudo", access: .write))
        let sourceOrder = CELPolicy(rules: [unconditional, laterUnconditional]).decide(request(path: "/etc/pam.d/sudo"))

        #expect(conditionFirst.summary == .decided(.deny, ruleID: conditional.id))
        #expect(sourceOrder.summary == .decided(.allow, ruleID: unconditional.id))
    }

    @Test("a false applies condition passes to the next rule")
    func falseAppliesConditionPassesToNextRule() throws {
        let unconditional = try rule("/etc/pam.d", evaluation: "ALLOW")
        let conditional = try rule("/etc/pam.d", appliesCondition: "access == WRITE", evaluation: "DENY")
        let policy = CELPolicy(rules: [unconditional, conditional])

        let decision = policy.decide(request(path: "/etc/pam.d/sudo", access: .read))

        #expect(decision.summary == .decided(.allow, ruleID: unconditional.id))
    }

    @Test("no matching path gives noRuleApplies")
    func noMatchingPathGivesNoRuleApplies() throws {
        let policy = CELPolicy(rules: [try rule("/etc/pam.d", evaluation: "DENY")])

        let decision = policy.decide(request(path: "/etc/hosts"))

        #expect(decision.summary == .noRuleApplies)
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

        #expect(allowThenAuthorization.summary == .decided(.requireAuthorization, ruleID: authorizationRule.id))
        #expect(denyThenAuthorization.summary == .decided(.deny, ruleID: denyRule.id))
        #expect(unprotectedThenAllow.summary == .noRuleApplies)
        #expect(allowThenUnprotected.summary == .decided(.allow, ruleID: allowRule.id))
    }

    @Test("two authorization decisions keep the first rule ID")
    func twoAuthorizationDecisionsKeepFirstRuleID() throws {
        let first = try rule("/first", evaluation: "REQUIRE_AUTHORIZATION")
        let second = try rule("/second", evaluation: "REQUIRE_AUTHORIZATION")
        let policy = CELPolicy(rules: [first, second])

        let decision = policy.decide(request(path: "/first/a", secondaryPath: "/second/b"))

        #expect(decision.summary == .decided(.requireAuthorization, ruleID: first.id))
    }

    @Test("a failed or deny decision on the primary path is kept over a failed or deny secondary decision")
    func primaryFailedOrDenyIsKept() throws {
        let denyRule = try rule("/deny", evaluation: "DENY")
        let failing = try failingRule("/failing")
        let policy = CELPolicy(rules: [denyRule, failing])

        let denyThenFailed = policy.decide(request(path: "/deny/a", secondaryPath: "/failing/b"))
        let failedThenDeny = policy.decide(request(path: "/failing/a", secondaryPath: "/deny/b"))

        #expect(denyThenFailed.summary == .decided(.deny, ruleID: denyRule.id))
        #expect(failedThenDeny == .failed(Self.fakeFailure, rule: failing.identity))
    }

    @Test("a failed decision beats an authorization or allow decision")
    func failedBeatsAuthorizationAndAllow() throws {
        let authorizationRule = try rule("/authorize", evaluation: "REQUIRE_AUTHORIZATION")
        let failing = try failingRule("/failing")
        let policy = CELPolicy(rules: [authorizationRule, failing])

        let decision = policy.decide(request(path: "/authorize/a", secondaryPath: "/failing/b"))

        #expect(decision == .failed(Self.fakeFailure, rule: failing.identity))
    }

    @Test("subtree reach folds the rules beneath from the first rule in source order")
    func subtreeReachFoldsRulesBeneathFromFirstRule() throws {
        let firstAuthorization = try rule("/Users/me/b", evaluation: "REQUIRE_AUTHORIZATION")
        let secondAuthorization = try rule("/Users/me/a", evaluation: "REQUIRE_AUTHORIZATION")
        let policy = CELPolicy(rules: [firstAuthorization, secondAuthorization])

        let decision = policy.decide(request(path: "/Users/me", reach: .subtree))

        #expect(decision.summary == .decided(.requireAuthorization, ruleID: firstAuthorization.id))
    }

    @Test("subtree reach keeps noRuleApplies on the path over an allow decision beneath")
    func subtreeReachKeepsNoRuleAppliesOverAllowBeneath() throws {
        let beneath = try rule("/Users/me/a", evaluation: "ALLOW")
        let policy = CELPolicy(rules: [beneath])

        let decision = policy.decide(request(path: "/Users/me", reach: .subtree))

        #expect(decision.summary == .noRuleApplies)
    }

    @Test("subtree reach evaluates rules beneath the path with access WRITE")
    func subtreeReachEvaluatesRulesBeneathWithWriteAccess() throws {
        let beneath = try rule("/Users/me/secret", appliesCondition: "access == WRITE", evaluation: "access == WRITE ? DENY : ALLOW")
        let policy = CELPolicy(rules: [beneath])

        let subtree = policy.decide(request(path: "/Users/me", reach: .subtree, access: .read))
        let singlePath = policy.decide(request(path: "/Users/me", reach: .singlePath, access: .read))

        #expect(subtree.summary == .decided(.deny, ruleID: beneath.id))
        #expect(singlePath.summary == .noRuleApplies)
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

        #expect(decision == .failed(Self.fakeFailure, rule: failing.identity))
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

        #expect(decision == .failed(Self.fakeFailure, rule: failingCondition.identity))
    }

    @Test("an evaluation that returns a value that is not a decision gives failed with the rule ID")
    func nonDecisionEvaluationGivesFailed() throws {
        let stringRule = rule("/etc", appliesCondition: nil, evaluation: try program(returning: .success(.string("ALLOW")), from: "DENY", expecting: .decision))
        let policy = CELPolicy(rules: [stringRule])

        let decision = policy.decide(request(path: "/etc/hosts"))

        guard case .failed(.evaluationFailed, let rule) = decision else {
            Issue.record("expected an evaluation failure, got \(decision)")
            return
        }
        #expect(rule == stringRule.identity)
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

        guard case .failed(.evaluationFailed, let rule) = decision else {
            Issue.record("expected an evaluation failure, got \(decision)")
            return
        }
        #expect(rule == stringCondition.identity)
    }

    // MARK: Decision details

    @Test("a rule that never loads responsible reports itself")
    func ruleThatNeverLoadsResponsibleReportsItself() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "ALLOW")])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", responsible: Self.host)))

        #expect(verdict.checkedProcess == .itself)
    }

    @Test("a rule that loads a known responsible process reports it with its facts")
    func ruleThatLoadsKnownResponsibleReportsItsFacts() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: Self.readsResponsible)])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", responsible: Self.host)))

        #expect(verdict.decision == .allow)
        #expect(verdict.checkedProcess == .responsible(Self.host))
    }

    @Test("a rule that finds responsible null reports unknownResponsible")
    func ruleThatFindsResponsibleNullReportsUnknownResponsible() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: Self.readsResponsible)])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", responsible: nil)))

        #expect(verdict.decision == .deny)
        #expect(verdict.checkedProcess == .unknownResponsible)
    }

    @Test("the checked process resets between rules")
    func checkedProcessResetsBetweenRules() throws {
        let readsResponsibleFirst = try rule("/etc/pam.d", appliesCondition: "responsible == null", evaluation: "DENY")
        let decides = try rule("/etc", evaluation: "ALLOW")
        let policy = CELPolicy(rules: [readsResponsibleFirst, decides])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/pam.d/sudo", responsible: Self.host)))

        #expect(verdict.rule == decides.identity)
        #expect(verdict.checkedProcess == .itself)
    }

    @Test("REQUIRE_AUTHORIZATION reached when responsible is null gives deny")
    func requireAuthorizationWithNullResponsibleGivesDeny() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "responsible == null ? REQUIRE_AUTHORIZATION : ALLOW")])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", responsible: nil)))

        #expect(verdict.decision == .deny)
        #expect(verdict.checkedProcess == .unknownResponsible)
    }

    @Test("a ternary branch that is not taken and reads responsible reports itself")
    func untakenTernaryBranchThatReadsResponsibleReportsItself() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "access == WRITE ? (responsible == null ? DENY : ALLOW) : ALLOW")])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", access: .read, responsible: nil)))

        #expect(verdict.decision == .allow)
        #expect(verdict.checkedProcess == .itself)
    }

    @Test("a short-circuited && that reads responsible on its right side reports itself")
    func shortCircuitedAndThatReadsResponsibleReportsItself() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "(false && responsible != null) ? DENY : ALLOW")])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", responsible: nil)))

        #expect(verdict.decision == .allow)
        #expect(verdict.checkedProcess == .itself)
    }

    @Test("a responsible load inside exists reports the responsible process")
    func responsibleLoadInsideExistsReportsResponsible() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "process.ancestors.exists(ancestor, responsible != null) ? ALLOW : DENY")])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts", responsible: Self.host, processAncestors: { [Self.editor] })))

        #expect(verdict.decision == .allow)
        #expect(verdict.checkedProcess == .responsible(Self.host))
    }

    @Test("the verdict carries title, source, applies path and session duration")
    func verdictCarriesRuleIdentityAndSessionDuration() throws {
        let titled = CELRule(
            id: UUID(),
            source: .mdm,
            title: "Protect the hosts file",
            appliesPath: "/etc/hosts",
            doubleStarParentMatching: .allNestedDirectories,
            appliesCondition: nil,
            evaluation: try CELCompiler.compile("REQUIRE_AUTHORIZATION", expecting: .decision).get(),
            authorizationSessionDuration: 45
        )
        let policy = CELPolicy(rules: [titled])

        let verdict = try verdict(of: policy.decide(request(path: "/etc/hosts")))

        #expect(verdict == CELRuleVerdict(
            decision: .requireAuthorization,
            rule: CELRuleIdentity(id: titled.id, source: .mdm, appliesPath: "/etc/hosts", title: "Protect the hosts file"),
            checkedProcess: .itself,
            sessionDuration: 45,
            additionalSessions: []
        ))
    }

    @Test("two REQUIRE_AUTHORIZATION rules on primary and secondary paths keep both sessions")
    func primaryAndSecondaryAuthorizationKeepBothSessions() throws {
        let first = try rule("/a", evaluation: "REQUIRE_AUTHORIZATION", sessionDuration: 60)
        let second = try rule("/b", evaluation: "REQUIRE_AUTHORIZATION", sessionDuration: 120)
        let policy = CELPolicy(rules: [first, second])

        let decision = policy.decide(request(path: "/a/file", secondaryPath: "/b/file"))

        let verdict = try verdict(of: decision)
        #expect(verdict.rule == first.identity)
        #expect(verdict.additionalSessions == [AuthorizationSessionRequirement(rulePrefix: "/b", sessionDuration: 120)])
        #expect(decision.authorizationSessions == [
            AuthorizationSessionRequirement(rulePrefix: "/a", sessionDuration: 60),
            AuthorizationSessionRequirement(rulePrefix: "/b", sessionDuration: 120),
        ])
    }

    @Test("one REQUIRE_AUTHORIZATION rule on both paths gives one session")
    func sameAuthorizationRuleOnBothPathsGivesOneSession() throws {
        let only = try rule("/a", evaluation: "REQUIRE_AUTHORIZATION", sessionDuration: 60)
        let policy = CELPolicy(rules: [only])

        let decision = policy.decide(request(path: "/a/file", secondaryPath: "/a/other"))

        #expect(decision.authorizationSessions == [AuthorizationSessionRequirement(rulePrefix: "/a", sessionDuration: 60)])
    }

    @Test("subtree reach with two REQUIRE_AUTHORIZATION rules beneath keeps both sessions")
    func subtreeReachKeepsBothSessions() throws {
        let first = try rule("/Users/me/b", evaluation: "REQUIRE_AUTHORIZATION", sessionDuration: 60)
        let second = try rule("/Users/me/a", evaluation: "REQUIRE_AUTHORIZATION", sessionDuration: 120)
        let policy = CELPolicy(rules: [first, second])

        let verdict = try verdict(of: policy.decide(request(path: "/Users/me", reach: .subtree)))

        #expect(verdict.rule == first.identity)
        #expect(verdict.additionalSessions == [AuthorizationSessionRequirement(rulePrefix: "/Users/me/a", sessionDuration: 120)])
    }

    @Test("a decision without REQUIRE_AUTHORIZATION has no sessions")
    func decisionWithoutAuthorizationHasNoSessions() throws {
        let policy = CELPolicy(rules: [try rule("/a", evaluation: "ALLOW")])

        let decision = policy.decide(request(path: "/a/file"))

        #expect(decision.authorizationSessions == [])
    }

    // MARK: - Input volatility

    @Test("a responsible.ancestors.exists read records a volatile input")
    func responsibleAncestorsExistsRecordsVolatileInput() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "responsible == null ? DENY : (responsible.ancestors.exists(a, a.team_id == \"HOSTTEAM01\") ? ALLOW : DENY)")])

        let evaluation = policy.evaluate(request(path: "/etc/hosts", responsible: Self.host))

        #expect(evaluation.inputVolatility == .readsVolatileInput)
    }

    @Test("a taken read in the right operand of || records a volatile input")
    func takenRightOperandOfOrRecordsVolatileInput() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "(false || responsible == null) ? DENY : ALLOW")])

        let evaluation = policy.evaluate(request(path: "/etc/hosts", responsible: Self.host))

        #expect(evaluation.inputVolatility == .readsVolatileInput)
    }

    @Test("two separate evaluations do not share input volatility")
    func separateEvaluationsDoNotShareVolatility() throws {
        let readsResponsible = try rule("/etc", evaluation: Self.readsResponsible)
        let stable = try rule("/stable", evaluation: "ALLOW")
        let policy = CELPolicy(rules: [readsResponsible, stable])

        let volatile = policy.evaluate(request(path: "/etc/hosts", responsible: Self.host))
        let afterVolatile = policy.evaluate(request(path: "/stable/file", responsible: Self.host))

        #expect(volatile.inputVolatility == .readsVolatileInput)
        #expect(afterVolatile.inputVolatility == .stableOnly)
    }

    @Test("a volatile read on the secondary path is part of the evaluation")
    func secondaryPathVolatileReadIsRecorded() throws {
        let primary = try rule("/primary", evaluation: "ALLOW")
        let secondary = try rule("/secondary", evaluation: Self.readsResponsible)
        let policy = CELPolicy(rules: [primary, secondary])

        let evaluation = policy.evaluate(request(path: "/primary/a", secondaryPath: "/secondary/b", responsible: Self.host))

        #expect(evaluation.inputVolatility == .readsVolatileInput)
    }

    @Test("a volatile read in a rule beneath a subtree path is part of the evaluation")
    func subtreeVolatileReadIsRecorded() throws {
        let beneath = try rule("/tree/inner", evaluation: Self.readsResponsible)
        let policy = CELPolicy(rules: [beneath])

        let evaluation = policy.evaluate(request(path: "/tree", reach: .subtree, responsible: Self.host))

        #expect(evaluation.inputVolatility == .readsVolatileInput)
    }

    // MARK: - Cacheability

    private func cacheability(
        of policy: CELPolicy,
        _ policyRequest: CELPolicyRequest,
        scope: CELAllowCacheScope = .requestedAndOtherAccess
    ) -> CELCacheableDecision {
        policy.decide(policyRequest, cacheScope: scope)
    }

    @Test("only the requested and other access scope runs the other access evaluation")
    func onlyRequestedAndOtherAccessScopeRunsOtherAccessEvaluation() throws {
        let readsAncestryOnWrite = "access == WRITE ? (process.ancestors.exists(a, a.team_id == \"EDITORTEAM\") ? ALLOW : DENY) : ALLOW"
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: readsAncestryOnWrite)])
        let notCachedAncestry = FakeAncestry()
        let requestedAccessAncestry = FakeAncestry()
        let otherAccessAncestry = FakeAncestry()

        _ = cacheability(of: policy, request(path: "/etc/hosts", access: .read, processAncestors: notCachedAncestry.ancestors), scope: .notCached)
        _ = cacheability(of: policy, request(path: "/etc/hosts", access: .read, processAncestors: requestedAccessAncestry.ancestors), scope: .requestedAccess)
        _ = cacheability(of: policy, request(path: "/etc/hosts", access: .read, processAncestors: otherAccessAncestry.ancestors), scope: .requestedAndOtherAccess)

        #expect(notCachedAncestry.readCount == 0)
        #expect(requestedAccessAncestry.readCount == 0)
        #expect(otherAccessAncestry.readCount == 1)
    }

    @Test("a stable allow on both accesses is cacheable")
    func stableAllowOnBothAccessesIsCacheable() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "ALLOW")])

        let decision = cacheability(of: policy, request(path: "/etc/hosts"))

        #expect(decision.cacheability == .cacheable)
    }

    @Test("a read allow with a write deny is not cacheable")
    func readAllowWithWriteDenyIsNotCacheable() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "access == WRITE ? DENY : ALLOW")])

        let decision = cacheability(of: policy, request(path: "/etc/hosts", access: .read))

        #expect(decision.cacheability == .notCacheable)
        #expect(try verdict(of: decision.decision).decision == .allow)
    }

    @Test("a write allow with a read deny is not cacheable")
    func writeAllowWithReadDenyIsNotCacheable() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "access == READ ? DENY : ALLOW")])

        let decision = cacheability(of: policy, request(path: "/etc/hosts", access: .write))

        #expect(decision.cacheability == .notCacheable)
        #expect(try verdict(of: decision.decision).decision == .allow)
    }

    @Test("a readdir needs only its read result")
    func readdirNeedsOnlyItsReadResult() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "access == WRITE ? DENY : ALLOW")])

        let decision = cacheability(of: policy, request(path: "/etc", access: .read), scope: .requestedAccess)

        #expect(decision.cacheability == .cacheable)
    }

    @Test("noRuleApplies from a stable false applies condition on both accesses is cacheable")
    func stableFalseAppliesConditionIsCacheable() throws {
        let policy = CELPolicy(rules: [try rule("/etc", appliesCondition: "operation == \"readdir\"", evaluation: "DENY")])

        let decision = cacheability(of: policy, request(path: "/etc/hosts"))

        #expect(decision.decision == .noRuleApplies)
        #expect(decision.cacheability == .cacheable)
    }

    @Test("a consulted rule whose applies condition read responsible makes the decision not cacheable")
    func consultedAppliesConditionReadingResponsibleIsNotCacheable() throws {
        let readsResponsible = try rule("/etc", appliesCondition: "responsible == null ? false : responsible.team_id == \"X\"", evaluation: "DENY")
        let fallback = try rule("/etc", evaluation: "ALLOW")
        let policy = CELPolicy(rules: [readsResponsible, fallback])

        let decision = cacheability(of: policy, request(path: "/etc/hosts", responsible: nil))

        #expect(try verdict(of: decision.decision).decision == .allow)
        #expect(decision.cacheability == .notCacheable)
    }

    @Test("deny and REQUIRE_AUTHORIZATION are never cacheable", arguments: ["DENY", "REQUIRE_AUTHORIZATION"])
    func denyAndAuthorizationAreNeverCacheable(evaluation: String) throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: evaluation)])

        let decision = cacheability(of: policy, request(path: "/etc/hosts", responsible: Self.host))

        #expect(decision.cacheability == .notCacheable)
    }

    @Test("a failed evaluation is never cacheable")
    func failedEvaluationIsNeverCacheable() throws {
        let policy = CELPolicy(rules: [try failingRule("/etc")])

        let decision = cacheability(of: policy, request(path: "/etc/hosts"))

        #expect(decision.cacheability == .notCacheable)
    }

    @Test("notCached scope is never cacheable")
    func notCachedScopeIsNeverCacheable() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "ALLOW")])

        let decision = cacheability(of: policy, request(path: "/etc/hosts"), scope: .notCached)

        #expect(decision.cacheability == .notCacheable)
    }

    @Test("a secondary path or subtree request is never cacheable")
    func secondaryPathOrSubtreeIsNeverCacheable() throws {
        let policy = CELPolicy(rules: [try rule("/etc", evaluation: "ALLOW")])

        let secondary = cacheability(of: policy, request(path: "/etc/hosts", secondaryPath: "/etc/other"))
        let subtree = cacheability(of: policy, request(path: "/etc", reach: .subtree))

        #expect(secondary.cacheability == .notCacheable)
        #expect(subtree.cacheability == .notCacheable)
    }
}
