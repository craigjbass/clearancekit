import Foundation
import Testing

@Suite("CEL rule definition compiler")
struct CELRuleDefinitionCompilerTests {
    private static let validPath = "/etc/pam.d"
    private static let relativePath = "etc/pam.d"
    private static let validEvaluation = "process.signature in ['A:b'] ? ALLOW : DENY"
    private static let sessionDuration: TimeInterval = 90

    private func definition(
        title: String = "Protect PAM configuration",
        appliesPath: String = Self.validPath,
        appliesCondition: String? = nil,
        evaluation: String = Self.validEvaluation
    ) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: title,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: appliesPath,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: Self.sessionDuration,
            tests: []
        )
    }

    @Test("compiles a valid definition with its source, title and allNestedDirectories")
    func compilesValidDefinition() throws {
        let valid = definition(appliesCondition: "access == WRITE")

        let rule = try CELRuleDefinitionCompiler.compile(valid, source: .mdm).get()

        #expect(rule.identity == CELRuleIdentity(id: valid.id, source: .mdm, appliesPath: Self.validPath, title: valid.title))
        #expect(rule.doubleStarParentMatching == .allNestedDirectories)
        #expect(rule.hasAppliesCondition)
        #expect(rule.evaluation.source == Self.validEvaluation)
        #expect(rule.authorizationSessionDuration == Self.sessionDuration)
    }

    @Test("compiled rule carries the definition's double-star mode")
    func compilerPassesDoubleStarMode() throws {
        let stopping = CELRuleDefinition(
            id: UUID(),
            title: "t",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/etc/**",
            appliesCondition: nil,
            evaluation: "DENY",
            authorizationSessionDuration: Self.sessionDuration,
            doubleStarParentMatching: .stopAtDoubleStar,
            tests: []
        )

        let rule = try CELRuleDefinitionCompiler.compile(stopping, source: .mdm).get()

        #expect(rule.doubleStarParentMatching == .stopAtDoubleStar)
    }

    @Test("records at compile time which process data the condition and evaluation read",
          arguments: [
            (nil, "ALLOW", false, false),
            ("responsible != null", "ALLOW", false, true),
            (nil, "responsible == null ? DENY : ALLOW", false, true),
            ("process.ancestors.exists(ancestor, ancestor.team_id == 'T')", "ALLOW", true, false),
            (nil, "responsible == null ? DENY : (responsible.ancestors.exists(ancestor, ancestor.team_id == 'T') ? ALLOW : DENY)", true, true),
          ] as [(String?, String, Bool, Bool)])
    func recordsReadFlags(appliesCondition: String?, evaluation: String, readsAncestors: Bool, readsResponsible: Bool) throws {
        let rule = try CELRuleDefinitionCompiler.compile(definition(appliesCondition: appliesCondition, evaluation: evaluation), source: .user).get()

        #expect(rule.readsAncestors == readsAncestors)
        #expect(rule.readsResponsible == readsResponsible)
    }

    @Test("a relative applies path gives invalidPath")
    func relativeAppliesPathGivesInvalidPath() {
        let compiled = CELRuleDefinitionCompiler.compile(definition(appliesPath: Self.relativePath), source: .user)

        #expect(compiled.failure == .invalidPath(.notAbsolute))
    }

    @Test("an applies condition with a decision result gives appliesCondition")
    func decisionAppliesConditionGivesAppliesCondition() {
        let compiled = CELRuleDefinitionCompiler.compile(definition(appliesCondition: "DENY"), source: .user)

        #expect(compiled.failure == .appliesCondition(.wrongResultType(expected: .bool, found: .decision)))
    }

    @Test("a boolean evaluation gives evaluation")
    func booleanEvaluationGivesEvaluation() {
        let compiled = CELRuleDefinitionCompiler.compile(definition(evaluation: "true"), source: .user)

        #expect(compiled.failure == .evaluation(.wrongResultType(expected: .decision, found: .bool)))
    }

    @Test("string constants include set members and literals")
    func stringConstantsIncludeSetMembersAndLiterals() throws {
        let program = try CELCompiler.compile(Self.validEvaluation, expecting: .decision).get()

        #expect(program.stringConstants == ["A:b"])
    }

    @Test("compile failures mark an invalid path notEnforced and a CEL error deniesAllAccess")
    func compileFailuresMarkEnforcement() {
        let invalidPath = definition(title: "Invalid path", appliesPath: Self.relativePath)
        let invalidEvaluation = definition(title: "Invalid evaluation", evaluation: "true")
        let valid = definition()

        let failures = [invalidPath, invalidEvaluation, valid].compactMap { definition -> CELRuleCompileFailure? in
            guard let error = CELRuleDefinitionCompiler.compile(definition, source: .user).failure else { return nil }
            return CELRuleDefinitionCompiler.compileFailure(of: definition, source: .user, error: error)
        }

        #expect(failures == [
            CELRuleCompileFailure(
                ruleID: invalidPath.id,
                source: .user,
                title: "Invalid path",
                appliesPath: Self.relativePath,
                errorText: String(describing: CELRuleCompileError.invalidPath(.notAbsolute)),
                enforcement: .notEnforced
            ),
            CELRuleCompileFailure(
                ruleID: invalidEvaluation.id,
                source: .user,
                title: "Invalid evaluation",
                appliesPath: Self.validPath,
                errorText: String(describing: CELRuleCompileError.evaluation(.wrongResultType(expected: .decision, found: .bool))),
                enforcement: .deniesAllAccess
            ),
        ])
    }

    @Test("translated rules carry the path pattern as title")
    func translatedRulesCarryPathPatternAsTitle() throws {
        let rule = FAARule(protectedPathPrefix: "/etc/ssh/")

        let compiled = try FAARuleTranslator.compile(rule).get()

        #expect(compiled.title == rule.protectedPathPrefix)
    }
}

private extension Result {
    var failure: Failure? {
        guard case .failure(let error) = self else { return nil }
        return error
    }
}
