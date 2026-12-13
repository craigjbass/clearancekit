import Foundation
import Testing

@Suite("FAA rule translator")
struct FAARuleTranslatorTests {
    private static let pamRuleID = UUID(uuidString: "A5816D31-EF55-4B7C-AF20-689D7AC3EF1A")!
    private static let largeListCount = 500

    private static let defaultChecks = """
    ["apple:com.apple.WebKit.Networking", "apple:com.apple.WebKit.WebContent", "apple:com.apple.WebKit.GPU", \
    "apple:com.apple.WebKit.WebContent.CaptivePortal", "apple:com.apple.WebKit.WebContent.Development", \
    "apple:com.apple.WebKit.WebContent.EnhancedSecurity"]
    """

    private static let pamAllowedSignatures = """
    ["apple:com.apple.installer", "apple:com.apple.SoftwareUpdateAgent", "apple:com.apple.mdmclient", "apple:com.apple.packagekit"]
    """

    private func rule(
        allowedProcessPaths: [String] = [],
        allowedSignatures: [ProcessSignature] = [],
        allowedAncestorProcessPaths: [String] = [],
        allowedAncestorSignatures: [ProcessSignature] = [],
        enforceOnWriteOnly: Bool = false,
        requireValidSigning: Bool = false,
        authorizedSignatures: [ProcessSignature] = [],
        requiresAuthorization: Bool = false,
        responsibleProcessChecks: [ProcessSignature] = []
    ) -> FAARule {
        FAARule(
            protectedPathPrefix: "/protected",
            allowedProcessPaths: allowedProcessPaths,
            allowedSignatures: allowedSignatures,
            allowedAncestorProcessPaths: allowedAncestorProcessPaths,
            allowedAncestorSignatures: allowedAncestorSignatures,
            enforceOnWriteOnly: enforceOnWriteOnly,
            requireValidSigning: requireValidSigning,
            authorizedSignatures: authorizedSignatures,
            requiresAuthorization: requiresAuthorization,
            responsibleProcessChecks: responsibleProcessChecks
        )
    }

    private func evaluate(_ source: String, path: String) throws -> CELValue {
        let program = try CELCompiler.compile(source, expecting: .bool).get()
        let process = CELProcessFacts(path: "/bin/tool", teamID: "TEAM", signingID: "com.example.tool")
        let context = CELEvaluationContext(
            path: path,
            access: .read,
            operation: "open",
            process: process,
            processAncestors: { [] },
            responsible: { nil },
            responsibleAncestors: { [] }
        )
        return try program.expression.evaluate(context).get()
    }

    @Test("definition(for:) keeps id, path, duration and double-star mode")
    func definitionKeepsFields() {
        let faaRule = FAARule(
            protectedPathPrefix: "/protected/**",
            enforceOnWriteOnly: true,
            authorizationSessionDuration: 120,
            doubleStarParentMatching: .stopAtDoubleStar
        )

        let definition = FAARuleTranslator.definition(for: faaRule)

        #expect(definition.id == faaRule.id)
        #expect(definition.title == "/protected/**")
        #expect(definition.appliesPath == "/protected/**")
        #expect(definition.ruleDescription == "")
        #expect(definition.mitreTechniqueIDs.isEmpty)
        #expect(definition.appliesCondition == "access == WRITE")
        #expect(definition.evaluation == FAARuleTranslator.translate(faaRule).evaluation)
        #expect(definition.authorizationSessionDuration == 120)
        #expect(definition.doubleStarParentMatching == .stopAtDoubleStar)
        #expect(definition.tests.isEmpty)
    }

    @Test("enforceOnWriteOnly becomes access == WRITE")
    func enforceOnWriteOnlyBecomesWriteAccessCondition() {
        let writeOnly = FAARuleTranslator.translate(rule(enforceOnWriteOnly: true))
        let always = FAARuleTranslator.translate(rule())

        #expect(writeOnly.appliesCondition == "access == WRITE")
        #expect(always.appliesCondition == nil)
    }

    @Test("pam.d rule translates to the source in the design doc")
    func pamRuleTranslatesToDesignSource() {
        let pamRule = FAARule(
            id: Self.pamRuleID,
            protectedPathPrefix: "/etc/pam.d",
            source: .builtin,
            allowedSignatures: [
                ProcessSignature(teamID: appleTeamID, signingID: "com.apple.installer"),
                ProcessSignature(teamID: appleTeamID, signingID: "com.apple.SoftwareUpdateAgent"),
                ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mdmclient"),
                ProcessSignature(teamID: appleTeamID, signingID: "com.apple.packagekit"),
            ],
            enforceOnWriteOnly: true
        )

        let translation = FAARuleTranslator.translate(pamRule)

        let expected = "process.signature in \(Self.defaultChecks)"
            + " ? (responsible == null ? DENY : responsible.signature in \(Self.pamAllowedSignatures) ? ALLOW : DENY)"
            + " : process.signature in \(Self.pamAllowedSignatures) ? ALLOW : DENY"
        #expect(translation == FAARuleTranslation(ruleID: Self.pamRuleID, appliesCondition: "access == WRITE", evaluation: expected))
    }

    @Test("X:* becomes team_id test, *:Y becomes signing_id test, *:* becomes true")
    func wildcardsBecomeFieldTests() {
        let mixed = rule(allowedSignatures: [
            ProcessSignature(teamID: "TEAMA", signingID: "*"),
            ProcessSignature(teamID: "TEAMB", signingID: "com.example.exact"),
            ProcessSignature(teamID: "*", signingID: "com.example.any"),
            ProcessSignature(teamID: "TEAMC", signingID: "*"),
        ])
        let everyone = rule(allowedSignatures: [
            ProcessSignature(teamID: "TEAMB", signingID: "com.example.exact"),
            ProcessSignature(teamID: "*", signingID: "*"),
        ])

        let mixedEvaluation = FAARuleTranslator.translate(mixed).evaluation
        let everyoneEvaluation = FAARuleTranslator.translate(everyone).evaluation

        #expect(mixedEvaluation == "process.signature in [\"TEAMB:com.example.exact\"] || process.team_id in [\"TEAMA\", \"TEAMC\"] || process.signing_id in [\"com.example.any\"] ? ALLOW : DENY")
        #expect(everyoneEvaluation == "true ? ALLOW : DENY")
    }

    @Test("a rule with no ancestor criteria never reads ancestors")
    func ruleWithoutAncestorCriteriaNeverReadsAncestors() throws {
        let withoutAncestors = rule(
            allowedProcessPaths: ["/bin/tool"],
            allowedSignatures: [ProcessSignature(teamID: "TEAM", signingID: "*")],
            requireValidSigning: true,
            authorizedSignatures: [ProcessSignature(teamID: "TEAMZ", signingID: "com.example.z")],
            requiresAuthorization: true,
            responsibleProcessChecks: defaultResponsibleProcessChecks
        )
        let withAncestors = rule(
            allowedAncestorProcessPaths: ["/bin/parent"],
            responsibleProcessChecks: defaultResponsibleProcessChecks
        )

        let withoutAncestorsRule = try FAARuleTranslator.compile(withoutAncestors).get()
        let withAncestorsRule = try FAARuleTranslator.compile(withAncestors).get()

        #expect(!withoutAncestorsRule.evaluation.analysis.readsProcessAncestors)
        #expect(!withoutAncestorsRule.evaluation.analysis.readsResponsibleAncestors)
        #expect(withAncestorsRule.evaluation.analysis.readsProcessAncestors)
        #expect(withAncestorsRule.evaluation.analysis.readsResponsibleAncestors)
    }

    @Test("criteria order follows decision(for:identifiedSubject:)")
    func criteriaOrderFollowsCurrentEvaluation() {
        let everyCriterion = rule(
            allowedProcessPaths: ["/bin/tool"],
            allowedSignatures: [ProcessSignature(teamID: "TEAMA", signingID: "com.example.a")],
            allowedAncestorProcessPaths: ["/bin/parent"],
            allowedAncestorSignatures: [ProcessSignature(teamID: "TEAMP", signingID: "*")],
            requireValidSigning: true,
            authorizedSignatures: [ProcessSignature(teamID: "TEAMZ", signingID: "com.example.z")],
            requiresAuthorization: true
        )

        let evaluation = FAARuleTranslator.translate(everyCriterion).evaluation

        #expect(evaluation == "process.team_id == \"\" ? DENY"
            + " : process.path in [\"/bin/tool\"] ? ALLOW"
            + " : process.signature in [\"TEAMA:com.example.a\"] ? ALLOW"
            + " : process.signature in [\"TEAMZ:com.example.z\"] ? REQUIRE_AUTHORIZATION"
            + " : process.team_id != \"\" ? REQUIRE_AUTHORIZATION"
            + " : process.ancestors.exists(ancestor, ancestor.path in [\"/bin/parent\"]) ? ALLOW"
            + " : process.ancestors.exists(ancestor, ancestor.team_id in [\"TEAMP\"]) ? ALLOW"
            + " : DENY")
    }

    @Test("quoted escapes quotes, backslashes and non-ASCII so the literal round-trips")
    func quotedLiteralRoundTrips() throws {
        let paths = [
            "/Users/x/\"odd\"\\dir",
            "/Users/zoë",
            "/Users/x/tab\there/new\nline",
            "/Users/x/bell\u{07}/escape\u{1B}/delete\u{7F}/return\r",
        ]

        for path in paths {
            let source = "path == \(CELStringLiteral.quoted(path))"
            let matches = try evaluate(source, path: path)
            #expect(matches == .bool(true), "source: \(source)")
        }
        #expect(CELStringLiteral.quoted("a\"b\\c\td\ne\u{07}ë") == "\"a\\\"b\\\\c\\td\\ne\\u0007ë\"")
    }

    @Test("compile keeps the rule path, matching mode, source and session duration")
    func compileKeepsRuleMetadata() throws {
        let source = FAARule(
            protectedPathPrefix: "/protected/**/secret",
            source: .mdm,
            allowedSignatures: [ProcessSignature(teamID: "TEAM", signingID: "*")],
            enforceOnWriteOnly: true,
            authorizationSessionDuration: 60,
            doubleStarParentMatching: .stopAtDoubleStar
        )

        let compiled = try FAARuleTranslator.compile(source).get()

        #expect(compiled.id == source.id)
        #expect(compiled.source == .mdm)
        #expect(compiled.appliesPath == "/protected/**/secret")
        #expect(compiled.doubleStarParentMatching == .stopAtDoubleStar)
        #expect(compiled.authorizationSessionDuration == 60)
        #expect(compiled.appliesCondition?.source == "access == WRITE")
        #expect(compiled.evaluation.source == FAARuleTranslator.translate(source).evaluation)
    }

    @Test("a rule with 500 signatures and 500 ancestor paths compiles within the limits")
    func largeRuleCompilesWithinLimits() throws {
        let signatures = (0..<Self.largeListCount).map { index in
            switch index % 3 {
            case 0: return ProcessSignature(teamID: "TEAM\(index)", signingID: "com.example.app\(index)")
            case 1: return ProcessSignature(teamID: "TEAM\(index)", signingID: "*")
            default: return ProcessSignature(teamID: "*", signingID: "com.example.app\(index)")
            }
        }
        let ancestorPaths = (0..<Self.largeListCount).map { "/Applications/Example\($0).app/Contents/MacOS/Example\($0)" }
        let large = FAARule(
            protectedPathPrefix: "/protected",
            allowedSignatures: signatures,
            allowedAncestorProcessPaths: ancestorPaths,
            allowedAncestorSignatures: signatures,
            authorizedSignatures: signatures
        )

        let compiled = FAARuleTranslator.compile(large)

        #expect(throws: Never.self) { try compiled.get() }
    }
}
