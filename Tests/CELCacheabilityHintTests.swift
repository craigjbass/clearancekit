import Foundation
import Testing

@Suite("CEL cacheability hint")
struct CELCacheabilityHintTests {
    private static let protectedPath = "/Users/*/Secrets"
    private static let sessionDuration: TimeInterval = 60

    private func definition(appliesCondition: String? = nil, evaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "Hint rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: Self.protectedPath,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: Self.sessionDuration
        )
    }

    private func definition(translating rule: FAARule) -> CELRuleDefinition {
        let translation = FAARuleTranslator.translate(rule)
        return definition(appliesCondition: translation.appliesCondition, evaluation: translation.evaluation)
    }

    @Test("a rule that reads only the process and the access is always cacheable")
    func processOnlyRuleIsAlwaysCacheable() {
        let hint = CELCacheabilityHint(for: definition(evaluation: "process.team_id == \"T\" ? ALLOW : DENY"))

        #expect(hint == .alwaysCacheable)
    }

    @Test(
        "a rule that reads responsible in either program is not cacheable for some processes",
        arguments: [
            (nil as String?, "responsible == null ? DENY : ALLOW"),
            ("responsible != null" as String?, "ALLOW"),
        ]
    )
    func responsibleRuleIsNotCacheableForSomeProcesses(appliesCondition: String?, evaluation: String) {
        let hint = CELCacheabilityHint(for: definition(appliesCondition: appliesCondition, evaluation: evaluation))

        #expect(hint == .notCacheableForSomeProcesses)
    }

    @Test("a rule that reads process ancestors is not cacheable for some processes")
    func ancestorRuleIsNotCacheableForSomeProcesses() {
        let hint = CELCacheabilityHint(for: definition(evaluation: "process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY"))

        #expect(hint == .notCacheableForSomeProcesses)
    }

    @Test("a rule that does not compile is always cacheable")
    func uncompilableRuleIsAlwaysCacheable() {
        let hint = CELCacheabilityHint(for: definition(evaluation: "ALLOW &&"))

        #expect(hint == .alwaysCacheable)
    }

    @Test("a translated rule with WebKit helper handling is not cacheable for some processes")
    func translatedRuleWithWebKitHandlingIsNotCacheableForSomeProcesses() {
        let rule = FAARule(
            protectedPathPrefix: Self.protectedPath,
            allowedSignatures: [ProcessSignature(teamID: "T", signingID: "com.example.tool")]
        )

        #expect(CELCacheabilityHint(for: definition(translating: rule)) == .notCacheableForSomeProcesses)
    }

    @Test("a translated signature-only rule is always cacheable")
    func translatedSignatureOnlyRuleIsAlwaysCacheable() {
        let rule = FAARule(
            protectedPathPrefix: Self.protectedPath,
            allowedSignatures: [ProcessSignature(teamID: "T", signingID: "com.example.tool")],
            responsibleProcessChecks: []
        )

        #expect(CELCacheabilityHint(for: definition(translating: rule)) == .alwaysCacheable)
    }
}
