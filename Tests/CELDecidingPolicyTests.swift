import Foundation
import Testing

@Suite("CEL deciding policy")
struct CELDecidingPolicyTests {
    private static let editor = CELProcessFacts(path: "/Applications/Editor.app/Contents/MacOS/Editor", teamID: "EDITORTEAM", signingID: "com.example.editor")
    private static let readsProcessAncestors = "process.ancestors.exists(ancestor, ancestor.team_id == \"PARENTTEAM\") ? ALLOW : DENY"
    private static let readsResponsibleAncestors = "responsible == null ? DENY : (responsible.ancestors.exists(ancestor, ancestor.team_id == \"PARENTTEAM\") ? ALLOW : DENY)"
    private static let readsResponsible = "responsible == null ? DENY : ALLOW"
    private static let failsToCompile = "process.unknown_field == \"x\" ? ALLOW : DENY"

    private enum CELDecidingPolicyTestFailure: Error {
        case notDecided(CELPolicyDecision)
    }

    private func definition(
        _ appliesPath: String,
        title: String = "A CEL rule",
        appliesCondition: String? = nil,
        evaluation: String
    ) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: appliesPath,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    private func sources(
        builtinRules: [CELRuleDefinition] = [],
        managedRules: [CELRuleDefinition] = [],
        userRules: [CELRuleDefinition] = []
    ) -> CELPolicySources {
        CELPolicySources(builtinRules: builtinRules, managedRules: managedRules, userRules: userRules)
    }

    private func translated(_ rule: FAARule) -> CELRuleDefinition {
        FAARuleTranslator.definition(for: rule)
    }

    private func request(path: String) -> CELPolicyRequest {
        CELPolicyRequest(
            path: path,
            secondaryPath: nil,
            reach: .singlePath,
            access: .read,
            operation: "open",
            process: Self.editor,
            responsible: { nil },
            processAncestors: { [] },
            responsibleAncestors: { [] }
        )
    }

    private func verdict(of decision: CELPolicyDecision) throws -> CELRuleVerdict {
        guard case .decided(let verdict) = decision else {
            throw CELDecidingPolicyTestFailure.notDecided(decision)
        }
        return verdict
    }

    private func identity(of definition: CELRuleDefinition, source: RuleSource) -> CELRuleIdentity {
        CELRuleIdentity(id: definition.id, source: source, appliesPath: definition.appliesPath, title: definition.title)
    }

    private func ruleWithTooLongCELSource() -> FAARule {
        let signatureCount = CELLexer.maximumSourceLength / 16
        let signatures = (0..<signatureCount).map { index in
            ProcessSignature(teamID: "TEAM\(index)X", signingID: "com.example.app\(index)")
        }
        return FAARule(protectedPathPrefix: "/too-long", allowedSignatures: signatures, doubleStarParentMatching: .stopAtDoubleStar)
    }

    // MARK: Rule order

    @Test("rule order is built-in, MDM, user, and each rule takes the source of its tier")
    func ruleOrderFollowsTiers() {
        let builtin = definition("/builtin", evaluation: "ALLOW")
        let managed = translated(FAARule(protectedPathPrefix: "/managed", source: .mdm))
        let managedCEL = definition("/managed-cel", evaluation: "ALLOW")
        let user = translated(FAARule(protectedPathPrefix: "/user", source: .user))
        let userCEL = definition("/user-cel", evaluation: "ALLOW")

        let deciding = CELDecidingPolicy(sources(
            builtinRules: [builtin],
            managedRules: [managed, managedCEL],
            userRules: [user, userCEL]
        ))

        #expect(deciding.policy.rules.map(\.id) == [builtin.id, managed.id, managedCEL.id, user.id, userCEL.id])
        #expect(deciding.policy.rules.map(\.source) == [.builtin, .mdm, .mdm, .user, .user])
    }

    @Test("an MDM CEL rule wins over a user rule at equal specificity")
    func managedCELRuleWinsOverUserRule() throws {
        let user = translated(FAARule(protectedPathPrefix: "/shared", source: .user))
        let managedCEL = definition("/shared", evaluation: "ALLOW")

        let deciding = CELDecidingPolicy(sources(managedRules: [managedCEL], userRules: [user]))

        let verdict = try verdict(of: deciding.policy.decide(request(path: "/shared/file")))
        #expect(verdict.rule == identity(of: managedCEL, source: .mdm))
        #expect(verdict.decision == .allow)
    }

    @Test("duplicate MDM CEL rule IDs are both enforced")
    func duplicateManagedCELRuleIDsAreBothEnforced() {
        let first = definition("/first", evaluation: "ALLOW")
        let second = CELRuleDefinition(
            id: first.id,
            title: first.title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/second",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )

        let deciding = CELDecidingPolicy(sources(managedRules: [first, second]))

        #expect(deciding.policy.rules.map(\.appliesPath) == ["/first", "/second"])
    }

    // MARK: Compile failures

    @Test("a CEL rule that fails to compile denies every access on its path and is listed")
    func failedCELRuleDeniesAllAndIsListed() throws {
        let broken = definition("/broken", title: "Broken rule", appliesCondition: "access == WRITE", evaluation: Self.failsToCompile)
        let compileError = try #require(CELRuleDefinitionCompiler.compile(broken, source: .user).failureValue)

        let deciding = CELDecidingPolicy(sources(userRules: [broken]))

        let verdict = try verdict(of: deciding.policy.decide(request(path: "/broken/file")))
        #expect(verdict.decision == .deny)
        #expect(verdict.rule == identity(of: broken, source: .user))
        #expect(deciding.policy.rules.first?.appliesCondition == nil)
        #expect(deciding.policy.rules.first?.doubleStarParentMatching == .allNestedDirectories)
        #expect(deciding.compileFailures == [CELRuleCompileFailure(
            ruleID: broken.id,
            source: .user,
            title: "Broken rule",
            appliesPath: "/broken",
            errorText: String(describing: compileError),
            enforcement: .deniesAllAccess
        )])
    }

    @Test("a translated FAARule that fails to compile denies on its path and is listed")
    func failedFAARuleDeniesAllAndIsListed() throws {
        let tooLong = ruleWithTooLongCELSource()

        let deciding = CELDecidingPolicy(sources(userRules: [translated(tooLong)]))

        let verdict = try verdict(of: deciding.policy.decide(request(path: "/too-long/file")))
        #expect(verdict.decision == .deny)
        #expect(verdict.rule.id == tooLong.id)
        #expect(deciding.policy.rules.first?.doubleStarParentMatching == .stopAtDoubleStar)
        #expect(deciding.compileFailures == [CELRuleCompileFailure(
            ruleID: tooLong.id,
            source: .user,
            title: "/too-long",
            appliesPath: "/too-long",
            errorText: String(describing: CELRuleCompileError.evaluation(.sourceTooLong(limit: CELLexer.maximumSourceLength))),
            enforcement: .deniesAllAccess
        )])
    }

    @Test("a definition with an invalid applies path is left out and listed as not enforced")
    func invalidAppliesPathIsLeftOutAndListed() throws {
        let invalid = definition("", title: "No path", evaluation: "DENY")
        let compileError = try #require(CELRuleDefinitionCompiler.compile(invalid, source: .mdm).failureValue)

        let deciding = CELDecidingPolicy(sources(managedRules: [invalid]))

        #expect(deciding.policy.decide(request(path: "/anything")) == .noRuleApplies)
        #expect(deciding.policy.rules.isEmpty)
        #expect(deciding.mutePatterns == [])
        #expect(deciding.compileFailures == [CELRuleCompileFailure(
            ruleID: invalid.id,
            source: .mdm,
            title: "No path",
            appliesPath: "",
            errorText: String(describing: compileError),
            enforcement: .notEnforced
        )])
    }

    @Test("the deny-all program returns DENY from the source DENY")
    func denyAllProgramReturnsDeny() {
        let context = CELEvaluationContext(
            path: "/file",
            access: .read,
            operation: "open",
            process: Self.editor,
            processAncestors: { [] },
            responsible: { nil },
            responsibleAncestors: { [] }
        )

        #expect(CELDecidingPolicy.denyAll.expression.evaluate(context) == .success(.decision(.deny)))
        #expect(CELDecidingPolicy.denyAll.source == "DENY")
    }

    // MARK: Classification

    @Test("a CEL rule that reads process ancestors classifies as ancestryRequired")
    func processAncestorsClassifyAsAncestryRequired() {
        let reads = definition("/ancestry", evaluation: Self.readsProcessAncestors)
        let deciding = CELDecidingPolicy(sources(userRules: [reads]))

        let classification = deciding.classify(path: "/ancestry/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .ancestryRequired(identity(of: reads, source: .user)))
    }

    @Test("a CEL rule that reads responsible ancestors classifies as ancestryRequired")
    func responsibleAncestorsClassifyAsAncestryRequired() {
        let reads = definition("/ancestry", evaluation: Self.readsResponsibleAncestors)
        let deciding = CELDecidingPolicy(sources(userRules: [reads]))

        let classification = deciding.classify(path: "/ancestry/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .ancestryRequired(identity(of: reads, source: .user)))
    }

    @Test("an applies condition that reads process ancestors classifies as ancestryRequired")
    func appliesConditionAncestorsClassifyAsAncestryRequired() {
        let reads = definition("/ancestry", appliesCondition: "process.ancestors.exists(ancestor, ancestor.team_id == \"PARENTTEAM\")", evaluation: "DENY")
        let deciding = CELDecidingPolicy(sources(userRules: [reads]))

        let classification = deciding.classify(path: "/ancestry/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .ancestryRequired(identity(of: reads, source: .user)))
    }

    @Test("a CEL rule with no ancestor reads classifies as processLevelOnly")
    func noAncestorReadsClassifyAsProcessLevelOnly() {
        let plain = definition("/plain", evaluation: Self.readsResponsible)
        let deciding = CELDecidingPolicy(sources(userRules: [plain]))

        let classification = deciding.classify(path: "/plain/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .processLevelOnly(identity(of: plain, source: .user)))
    }

    @Test("the first rule in policy order names the classification and any ancestry read makes it ancestryRequired")
    func firstRuleNamesClassification() {
        let managed = definition("/shared", evaluation: "DENY")
        let user = definition("/shared/inner", evaluation: Self.readsProcessAncestors)
        let deciding = CELDecidingPolicy(sources(managedRules: [managed], userRules: [user]))

        let classification = deciding.classify(path: "/shared/inner/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .ancestryRequired(identity(of: managed, source: .mdm)))
    }

    @Test("a path no rule protects classifies as noRuleApplies")
    func unprotectedPathClassifiesAsNoRuleApplies() {
        let deciding = CELDecidingPolicy(sources(userRules: [definition("/plain", evaluation: "DENY")]))

        let classification = deciding.classify(path: "/elsewhere/file", secondaryPath: nil, reach: .singlePath)

        #expect(classification == .noRuleApplies)
    }

    @Test("subtree reach counts CEL rules beneath the path")
    func subtreeReachCountsRulesBeneath() {
        let beneath = definition("/parent/child", evaluation: "DENY")
        let deciding = CELDecidingPolicy(sources(userRules: [beneath]))

        let singlePath = deciding.classify(path: "/parent", secondaryPath: nil, reach: .singlePath)
        let subtree = deciding.classify(path: "/parent", secondaryPath: nil, reach: .subtree)

        #expect(singlePath == .noRuleApplies)
        #expect(subtree == .processLevelOnly(identity(of: beneath, source: .user)))
    }

    @Test("a secondary path that needs ancestry makes the classification ancestryRequired")
    func secondaryPathAncestryWins() {
        let plain = definition("/plain", evaluation: "DENY")
        let reads = definition("/ancestry", evaluation: Self.readsProcessAncestors)
        let deciding = CELDecidingPolicy(sources(userRules: [plain, reads]))

        let classification = deciding.classify(path: "/plain/file", secondaryPath: "/ancestry/file", reach: .singlePath)

        #expect(classification == .ancestryRequired(identity(of: reads, source: .user)))
    }

    // MARK: Responsible read

    private static let webKitNetworking = CELProcessFacts(path: "/System/Library/Frameworks/WebKit.framework/Networking", teamID: appleTeamID, signingID: "com.apple.WebKit.Networking")

    @Test("a user or MDM CEL rule that reads responsible at the top level reads it for every process")
    func topLevelResponsibleReadCoversEveryProcess() {
        let user = CELDecidingPolicy(sources(userRules: [definition("/a", evaluation: Self.readsResponsible)]))
        let managed = CELDecidingPolicy(sources(managedRules: [definition("/a", appliesCondition: "responsible == null", evaluation: "DENY")]))

        #expect(user.readsResponsible(for: Self.editor))
        #expect(managed.readsResponsible(for: Self.editor))
    }

    @Test("a translated rule with the default responsible checks reads responsible only for WebKit processes")
    func translatedRuleReadsResponsibleForWebKitOnly() {
        let deciding = CELDecidingPolicy(sources(userRules: [translated(FAARule(protectedPathPrefix: "/a"))]))

        #expect(!deciding.readsResponsible(for: Self.editor))
        #expect(deciding.readsResponsible(for: Self.webKitNetworking))
    }

    @Test("a translated rule that checks every responsible process reads responsible for every process")
    func translatedRuleWithWildcardChecksReadsForEveryProcess() {
        let checksEveryProcess = FAARule(protectedPathPrefix: "/a", responsibleProcessChecks: [ProcessSignature(teamID: "*", signingID: "*")])
        let deciding = CELDecidingPolicy(sources(userRules: [translated(checksEveryProcess)]))

        #expect(deciding.readsResponsible(for: Self.editor))
    }

    @Test("rules that do not read responsible read it for no process")
    func rulesWithoutResponsibleReadNoProcess() {
        let deciding = CELDecidingPolicy(sources(userRules: [
            translated(FAARule(protectedPathPrefix: "/a", responsibleProcessChecks: [])),
            definition("/b", evaluation: "ALLOW"),
        ]))

        #expect(!deciding.readsResponsible(for: Self.editor))
        #expect(!deciding.readsResponsible(for: Self.webKitNetworking))
    }

    @Test("a guard that reads more than scalar process fields reads responsible for every process",
          arguments: [
              "path.startsWith(\"/a\") ? (responsible == null ? DENY : ALLOW) : DENY",
              "process.ancestors.exists(ancestor, ancestor.team_id == \"T\") ? (responsible == null ? DENY : ALLOW) : DENY",
              "process.team_id == \"T\" ? DENY : (responsible == null ? DENY : ALLOW)",
          ])
    func unsupportedGuardShapeReadsForEveryProcess(evaluation: String) {
        let deciding = CELDecidingPolicy(sources(userRules: [definition("/a", evaluation: evaluation)]))

        #expect(deciding.readsResponsible(for: Self.editor))
    }

    @Test("a guarded applies condition reads responsible only where the guard is true")
    func guardedAppliesConditionReadsWhereGuardIsTrue() {
        let appliesCondition = "process.team_id == \"apple\" ? responsible == null : false"
        let deciding = CELDecidingPolicy(sources(userRules: [definition("/a", appliesCondition: appliesCondition, evaluation: "DENY")]))

        #expect(!deciding.readsResponsible(for: Self.editor))
        #expect(deciding.readsResponsible(for: Self.webKitNetworking))
    }

    // MARK: Mute patterns

    @Test("mute patterns list the applies path of every enforced rule in policy order")
    func mutePatternsListEnforcedAppliesPaths() {
        let deciding = CELDecidingPolicy(sources(
            builtinRules: [definition("/builtin", evaluation: "ALLOW")],
            managedRules: [definition("/managed-cel", evaluation: "ALLOW"), definition("", evaluation: "DENY")],
            userRules: [translated(FAARule(protectedPathPrefix: "/user")), definition("/user-cel", evaluation: Self.failsToCompile)]
        ))

        #expect(deciding.mutePatterns == ["/builtin", "/managed-cel", "/user", "/user-cel"])
    }

    // MARK: Invalid translated paths

    @Test("a translated FAARule with a path that the validator rejects is listed and not enforced",
          arguments: ["/", "/Users/*//Secrets", "Users/*/Secrets"])
    func translatedRuleWithInvalidPathIsNotEnforced(path: String) throws {
        let rule = FAARule(protectedPathPrefix: path, source: .mdm)
        let compileError = try #require(CELRuleDefinitionCompiler.compile(translated(rule), source: .mdm).failureValue)

        let deciding = CELDecidingPolicy(sources(managedRules: [translated(rule)]))

        #expect(deciding.compileFailures == [CELRuleCompileFailure(
            ruleID: rule.id,
            source: .mdm,
            title: path,
            appliesPath: path,
            errorText: String(describing: compileError),
            enforcement: .notEnforced
        )])
        #expect(deciding.policy.rules.isEmpty)
        #expect(deciding.mutePatterns == [])
    }

    // MARK: Reserved built-in IDs

    private func reusing(_ builtin: CELRuleDefinition, appliesPath: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: builtin.id,
            title: "Not the built-in rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: appliesPath,
            appliesCondition: nil,
            evaluation: "ALLOW",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    @Test("a user rule with a built-in ID is not enforced and is listed")
    func userRuleWithBuiltinIDIsNotEnforced() throws {
        let builtin = definition("/protected", title: "Built-in rule", evaluation: "DENY")
        let user = reusing(builtin, appliesPath: "/elsewhere")

        let deciding = CELDecidingPolicy(sources(builtinRules: [builtin], userRules: [user]))

        #expect(deciding.compileFailures == [CELRuleCompileFailure(
            ruleID: builtin.id,
            source: .user,
            title: "Not the built-in rule",
            appliesPath: "/elsewhere",
            errorText: "This ID belongs to a built-in rule.",
            enforcement: .notEnforced
        )])
        #expect(deciding.policy.rules.map(\.source) == [.builtin])
        #expect(deciding.policy.decide(request(path: "/elsewhere/file")) == .noRuleApplies)
        #expect(try verdict(of: deciding.policy.decide(request(path: "/protected/file"))).decision == .deny)
        #expect(deciding.mutePatterns == ["/protected"])
    }

    @Test("an MDM rule with a built-in ID is not enforced and is listed")
    func managedRuleWithBuiltinIDIsNotEnforced() throws {
        let builtin = definition("/protected", title: "Built-in rule", evaluation: "DENY")
        let managed = reusing(builtin, appliesPath: "/protected")

        let deciding = CELDecidingPolicy(sources(builtinRules: [builtin], managedRules: [managed]))

        #expect(deciding.compileFailures == [CELRuleCompileFailure(
            ruleID: builtin.id,
            source: .mdm,
            title: "Not the built-in rule",
            appliesPath: "/protected",
            errorText: "This ID belongs to a built-in rule.",
            enforcement: .notEnforced
        )])
        let verdict = try verdict(of: deciding.policy.decide(request(path: "/protected/file")))
        #expect(verdict.decision == .deny)
        #expect(verdict.rule == identity(of: builtin, source: .builtin))
    }

    @Test("the shipped built-in rules compile with no failure")
    func shippedBuiltinRulesCompile() {
        let deciding = CELDecidingPolicy(sources(builtinRules: builtinCELRules))

        #expect(deciding.compileFailures == [])
        #expect(deciding.policy.rules.map(\.id) == builtinCELRules.map(\.id))
    }
}

private extension Result {
    var failureValue: Failure? {
        guard case .failure(let error) = self else { return nil }
        return error
    }
}
