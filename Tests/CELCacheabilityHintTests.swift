import Foundation
import Testing

@Suite("CEL cacheability hint")
struct CELCacheabilityHintTests {
    private static let protectedPath = "/Users/*/Secrets"
    private static let sessionDuration: TimeInterval = 60

    private func rule(appliesCondition: String? = nil, evaluation: String) throws -> CELRule {
        try CELRuleDefinitionCompiler.compile(definition(appliesCondition: appliesCondition, evaluation: evaluation), source: .user).get()
    }

    private func definition(appliesCondition: String? = nil, evaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "Hint rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: Self.protectedPath,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: Self.sessionDuration,
            tests: []
        )
    }

    private func rule(translating faaRule: FAARule) throws -> CELRule {
        let translation = FAARuleTranslator.translate(faaRule)
        return try rule(appliesCondition: translation.appliesCondition, evaluation: translation.evaluation)
    }

    @Test("a rule that reads only the process and the access is always cacheable")
    func processOnlyRuleIsAlwaysCacheable() throws {
        let hint = CELCacheabilityHint(for: try rule(evaluation: "process.team_id == \"T\" ? ALLOW : DENY"))

        #expect(hint == .alwaysCacheable)
    }

    @Test(
        "a rule that reads responsible in either program is not cacheable for some processes",
        arguments: [
            (nil as String?, "responsible == null ? DENY : ALLOW"),
            ("responsible != null" as String?, "ALLOW"),
        ]
    )
    func responsibleRuleIsNotCacheableForSomeProcesses(appliesCondition: String?, evaluation: String) throws {
        let hint = CELCacheabilityHint(for: try rule(appliesCondition: appliesCondition, evaluation: evaluation))

        #expect(hint == .notCacheableForSomeProcesses)
    }

    @Test("a rule that reads process ancestors is not cacheable for some processes")
    func ancestorRuleIsNotCacheableForSomeProcesses() throws {
        let hint = CELCacheabilityHint(for: try rule(evaluation: "process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY"))

        #expect(hint == .notCacheableForSomeProcesses)
    }

    @Test("a translated rule with WebKit helper handling is not cacheable for some processes")
    func translatedRuleWithWebKitHandlingIsNotCacheableForSomeProcesses() throws {
        let faaRule = FAARule(
            protectedPathPrefix: Self.protectedPath,
            allowedSignatures: [ProcessSignature(teamID: "T", signingID: "com.example.tool")]
        )

        #expect(CELCacheabilityHint(for: try rule(translating: faaRule)) == .notCacheableForSomeProcesses)
    }

    @Test("a translated signature-only rule is always cacheable")
    func translatedSignatureOnlyRuleIsAlwaysCacheable() throws {
        let faaRule = FAARule(
            protectedPathPrefix: Self.protectedPath,
            allowedSignatures: [ProcessSignature(teamID: "T", signingID: "com.example.tool")],
            responsibleProcessChecks: []
        )

        #expect(CELCacheabilityHint(for: try rule(translating: faaRule)) == .alwaysCacheable)
    }
}
