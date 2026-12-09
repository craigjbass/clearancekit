import Foundation
import Testing

@Suite("CEL allow risk")
struct CELAllowRiskTests {
    private static let protectedPath = "/Users/*/Secrets"
    private static let sessionDuration: TimeInterval = 60
    private static let maximumProbeIdentities = 64
    private static let maximumProbeDuration: Duration = .seconds(5)

    private static func harmlessSignatures(count: Int) -> [String] {
        (0..<count).map { "TEAM\($0):com.example.app\($0)" }
    }

    private static func listLiteral(_ values: [String]) -> String {
        values.map { "'\($0)'" }.joined(separator: ", ")
    }

    private func definition(appliesCondition: String? = nil, evaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "Probe rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: Self.protectedPath,
            appliesCondition: appliesCondition,
            evaluation: evaluation,
            authorizationSessionDuration: Self.sessionDuration,
            tests: []
        )
    }

    private func risk(of evaluation: String, appliesCondition: String? = nil) -> AllowRisk {
        allowRisk(for: definition(appliesCondition: appliesCondition, evaluation: evaluation))
    }

    @Test("an indexer allow is a Spotlight risk in two spellings")
    func indexerAllowIsSpotlightRisk() {
        #expect(risk(of: "process.signature in ['apple:com.apple.mds'] ? ALLOW : DENY") == .spotlightIndexer)
        #expect(risk(of: "process.team_id == 'apple' && process.signing_id == 'com.apple.mds' ? ALLOW : DENY") == .spotlightIndexer)
    }

    @Test("an indexer binary path allow is a Spotlight risk")
    func indexerPathAllowIsSpotlightRisk() {
        #expect(risk(of: "process.path == '/usr/libexec/mdsync' ? ALLOW : DENY") == .spotlightIndexer)
    }

    @Test("an indexer ancestor allow is a Spotlight risk")
    func indexerAncestorAllowIsSpotlightRisk() {
        #expect(risk(of: "process.ancestors.exists(a, a.signing_id == 'com.apple.mdworker') ? ALLOW : DENY") == .spotlightIndexer)
    }

    @Test("an unchecked WebKit allow is a WebKit service risk in two spellings")
    func uncheckedWebKitAllowIsWebKitRisk() {
        #expect(risk(of: "process.signature in ['apple:com.apple.WebKit.GPU'] ? ALLOW : DENY") == .webKitService)
        #expect(risk(of: "process.signing_id == 'com.apple.WebKit.GPU' && process.team_id == 'apple' ? ALLOW : DENY") == .webKitService)
    }

    @Test("a WebKit service allowed through its responsible app is a responsible process allow risk")
    func webKitThroughResponsibleAppIsResponsibleProcessAllow() {
        let evaluation = "process.signature in ['apple:com.apple.WebKit.Networking'] ? (responsible == null ? DENY : (responsible.signature in ['T2:com.example.app'] ? ALLOW : DENY)) : DENY"

        #expect(risk(of: evaluation) == .responsibleProcessAllow)
    }

    @Test("a responsible check outside WebKit is a broad responsible process check")
    func responsibleCheckOutsideWebKitIsBroad() {
        let evaluation = "process.signature in ['T1:com.example.helper'] ? (responsible == null ? DENY : (responsible.signature in ['T2:com.example.app'] ? ALLOW : DENY)) : DENY"

        #expect(risk(of: evaluation) == .broadResponsibleProcessCheck)
    }

    @Test("a responsible check that the unrelated responsible process also passes is not a broad check")
    func responsibleCheckPassedByUnrelatedIsNotBroad() {
        let evaluation = "process.signature in ['T1:com.example.helper'] ? (responsible == null ? DENY : ALLOW) : DENY"

        #expect(risk(of: evaluation) == .noKnownRisk)
    }

    @Test("a signing ID with no team test is a signing-ID-from-any-team risk in two spellings")
    func signingIDWithoutTeamIsAnyTeamRisk() {
        #expect(risk(of: "process.signing_id == 'com.example.tool' ? ALLOW : DENY") == .signingIDFromAnyTeam)
        #expect(risk(of: "process.signature.endsWith(':com.example.tool') ? ALLOW : DENY") == .signingIDFromAnyTeam)
    }

    @Test("a signing ID with a team test has no known risk")
    func signingIDWithTeamHasNoKnownRisk() {
        #expect(risk(of: "process.signature in ['TEAM123:com.example.tool'] ? ALLOW : DENY") == .noKnownRisk)
    }

    @Test("a require-authorization result counts as an allow")
    func requireAuthorizationCountsAsAllow() {
        #expect(risk(of: "process.signature in ['apple:com.apple.mds'] ? REQUIRE_AUTHORIZATION : DENY") == .spotlightIndexer)
    }

    @Test("a deny-only rule has no known risk")
    func denyOnlyRuleHasNoKnownRisk() {
        #expect(risk(of: "DENY") == .noKnownRisk)
    }

    @Test("a false applies condition hides the risk")
    func falseAppliesConditionHidesRisk() {
        let evaluation = "process.signature in ['apple:com.apple.mds'] ? ALLOW : DENY"

        #expect(risk(of: evaluation, appliesCondition: "access == WRITE && path == '/nowhere'") == .noKnownRisk)
    }

    @Test("an applies condition that holds for one access kind keeps the risk")
    func appliesConditionForWriteKeepsRisk() {
        let evaluation = "process.signature in ['apple:com.apple.mds'] ? ALLOW : DENY"

        #expect(risk(of: evaluation, appliesCondition: "access == WRITE") == .spotlightIndexer)
    }

    @Test("the probe path replaces each wildcard of the applies path")
    func probePathReplacesWildcards() {
        let rule = CELRuleDefinition(
            id: UUID(),
            title: "Probe rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Users/*/Library/**/Key?.db",
            appliesCondition: "path == '/Users/probe/Library/probe/Keyp.db'",
            evaluation: "process.signature in ['apple:com.apple.mds'] ? ALLOW : DENY",
            authorizationSessionDuration: Self.sessionDuration,
            tests: []
        )

        #expect(allowRisk(for: rule) == .spotlightIndexer)
    }

    @Test("an indexer allowed by path and signature is a Spotlight risk")
    func indexerByPathAndSignatureIsSpotlightRisk() {
        let evaluation = "process.path == '/System/Library/PrivateFrameworks/Spotlight.framework/mds' && process.signature == 'apple:com.apple.mds' ? ALLOW : DENY"

        #expect(risk(of: evaluation) == .spotlightIndexer)
    }

    @Test("the applies condition's constants give probe identities")
    func appliesConditionConstantsGiveIdentities() {
        #expect(risk(of: "ALLOW", appliesCondition: "process.signing_id == 'com.example.tool'") == .signingIDFromAnyTeam)
    }

    @Test("a rule with the maximum number of identities runs the probes")
    func maximumIdentitiesRunsProbes() {
        let signatures = Self.harmlessSignatures(count: Self.maximumProbeIdentities - 1) + ["apple:com.apple.mds"]

        #expect(risk(of: "process.signature in [\(Self.listLiteral(signatures))] ? ALLOW : DENY") == .spotlightIndexer)
    }

    @Test("a rule with more identities than the maximum is too many to check")
    func moreThanMaximumIdentitiesIsTooMany() {
        let signatures = Self.harmlessSignatures(count: Self.maximumProbeIdentities) + ["apple:com.apple.mds"]

        #expect(risk(of: "process.signature in [\(Self.listLiteral(signatures))] ? ALLOW : DENY") == .tooManyIdentitiesToCheck)
    }

    @Test("a deny-only rule with the maximum number of identities finishes in time")
    func maximumIdentitiesDenyOnlyFinishesInTime() {
        let signatures = Self.harmlessSignatures(count: Self.maximumProbeIdentities)
        let clock = ContinuousClock()

        let elapsed = clock.measure {
            #expect(risk(of: "process.signature in [\(Self.listLiteral(signatures))] ? DENY : DENY") == .noKnownRisk)
        }

        #expect(elapsed < Self.maximumProbeDuration)
    }

    @Test("the too-many-identities risk names what it could not test")
    func tooManyIdentitiesSubject() {
        #expect(AllowRisk.tooManyIdentitiesToCheck.subject == "too many process identities for the risk check to test")
    }

    @Test("a definition that does not compile has no known risk")
    func uncompilableDefinitionHasNoKnownRisk() {
        #expect(risk(of: "ALLOW +") == .noKnownRisk)
    }

    @Test("translated AllowRiskTests fixtures give the expected CEL risk")
    func translatedFixturesGiveExpectedRisk() throws {
        for fixture in FAARuleFixture.all {
            let celRule = try FAARuleTranslator.compile(fixture.rule).get()

            #expect(allowRisk(for: celRule) == expectedCELRisk(for: fixture.rule), "\(fixture.name)")
        }
    }

    // A translated rule with default WebKit checks lets a WebKit service through
    // when its responsible process is an identity the rule allows by itself, so the
    // probes find .responsibleProcessAllow, which allowRisk(for: FAARule) never returns.
    // A rule that allows nothing gives no probe an allow.
    private func expectedCELRisk(for rule: FAARule) -> AllowRisk {
        let faaRisk = allowRisk(for: rule)
        switch faaRisk {
        case .spotlightIndexer, .webKitService:
            return faaRisk
        case .noKnownRisk, .responsibleProcessAllow, .broadResponsibleProcessCheck, .signingIDFromAnyTeam, .tooManyIdentitiesToCheck:
            break
        }
        if rule.keepsWebKitResponsibleCheck && rule.allowsAnIdentityByItself { return .responsibleProcessAllow }
        if faaRisk == .broadResponsibleProcessCheck && rule.allowsNoIdentity { return .noKnownRisk }
        return faaRisk
    }
}

private extension FAARule {
    var keepsWebKitResponsibleCheck: Bool {
        responsibleProcessChecks.contains { check in
            defaultResponsibleProcessChecks.contains { check.matches(resolvedTeamID: $0.teamID, signingID: $0.signingID) }
        }
    }

    var allowsAnIdentityByItself: Bool {
        !(allowedSignatures + authorizedSignatures).isEmpty || !allowedProcessPaths.isEmpty
    }

    var allowsNoIdentity: Bool {
        allowedProcessPaths.isEmpty
            && allowedSignatures.isEmpty
            && allowedAncestorProcessPaths.isEmpty
            && allowedAncestorSignatures.isEmpty
            && authorizedSignatures.isEmpty
            && !requiresAuthorization
    }
}

private struct FAARuleFixture {
    let name: String
    let rule: FAARule

    private static let secrets = "/Users/*/Secrets"
    private static let webKitNetworkingPath = "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
    private static let webKitGPU = ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.GPU")
    private static let anyTeamTool = ProcessSignature(teamID: "*", signingID: "com.example.tool")

    static let all: [FAARuleFixture] = [
        FAARuleFixture(name: "indexer process path", rule: FAARule(protectedPathPrefix: secrets, allowedProcessPaths: ["/usr/libexec/mdsync"])),
        FAARuleFixture(name: "indexer ancestor process path", rule: FAARule(protectedPathPrefix: secrets, allowedAncestorProcessPaths: ["/usr/libexec/mdworker"])),
        FAARuleFixture(name: "lookalike indexer path", rule: FAARule(protectedPathPrefix: secrets, allowedProcessPaths: ["/usr/libexec/mds_stores"])),
        FAARuleFixture(name: "lookalike indexer helper path", rule: FAARule(protectedPathPrefix: secrets, allowedProcessPaths: ["/tmp/mdworker_shared_helper"])),
        FAARuleFixture(name: "indexer ancestor signature", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [ProcessSignature(teamID: "TEAM123", signingID: "com.example.app")],
            allowedAncestorSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mds")]
        )),
        FAARuleFixture(name: "Apple wildcard authorized signature", rule: FAARule(
            protectedPathPrefix: secrets,
            authorizedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "*")]
        )),
        FAARuleFixture(name: "no indexer signature", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedProcessPaths: ["/usr/bin/mdimport"],
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.finder")]
        )),
        FAARuleFixture(name: "WebKit signature with default checks", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking")]
        )),
        FAARuleFixture(name: "WebKit allowed signature with empty checks", rule: FAARule(protectedPathPrefix: secrets, allowedSignatures: [webKitGPU], responsibleProcessChecks: [])),
        FAARuleFixture(name: "WebKit ancestor signature with empty checks", rule: FAARule(protectedPathPrefix: secrets, allowedAncestorSignatures: [webKitGPU], responsibleProcessChecks: [])),
        FAARuleFixture(name: "WebKit authorized signature with empty checks", rule: FAARule(protectedPathPrefix: secrets, authorizedSignatures: [webKitGPU], responsibleProcessChecks: [])),
        FAARuleFixture(name: "WebKit service omitted from partial checks", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent")],
            responsibleProcessChecks: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking")]
        )),
        FAARuleFixture(name: "unchecked WebKit path", rule: FAARule(protectedPathPrefix: secrets, allowedProcessPaths: [webKitNetworkingPath], responsibleProcessChecks: [])),
        FAARuleFixture(name: "unchecked WebKit ancestor path", rule: FAARule(protectedPathPrefix: secrets, allowedAncestorProcessPaths: [webKitNetworkingPath], responsibleProcessChecks: [])),
        FAARuleFixture(name: "checked WebKit path", rule: FAARule(protectedPathPrefix: secrets, allowedProcessPaths: [webKitNetworkingPath])),
        FAARuleFixture(name: "Spotlight wins over WebKit", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [webKitGPU, ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mds")],
            responsibleProcessChecks: []
        )),
        FAARuleFixture(name: "check outside the default list", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [ProcessSignature(teamID: "TEAM123", signingID: "com.example.app")],
            responsibleProcessChecks: defaultResponsibleProcessChecks + [ProcessSignature(teamID: "TEAM1", signingID: "com.example.helper")]
        )),
        FAARuleFixture(name: "full wildcard check", rule: FAARule(protectedPathPrefix: secrets, responsibleProcessChecks: [ProcessSignature(teamID: "*", signingID: "*")])),
        FAARuleFixture(name: "Apple wildcard check", rule: FAARule(protectedPathPrefix: secrets, responsibleProcessChecks: [ProcessSignature(teamID: appleTeamID, signingID: "*")])),
        FAARuleFixture(name: "any team WebKit check", rule: FAARule(protectedPathPrefix: secrets, responsibleProcessChecks: [ProcessSignature(teamID: "*", signingID: "com.apple.WebKit.Networking")])),
        FAARuleFixture(name: "part of the default checks", rule: FAARule(
            protectedPathPrefix: secrets,
            responsibleProcessChecks: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking")]
        )),
        FAARuleFixture(name: "WebKit wins over broad check", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [webKitGPU],
            responsibleProcessChecks: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.helper")]
        )),
        FAARuleFixture(name: "Spotlight wins over broad check", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mds")],
            responsibleProcessChecks: [ProcessSignature(teamID: "*", signingID: "*")]
        )),
        FAARuleFixture(name: "wildcard team signature", rule: FAARule(protectedPathPrefix: secrets, allowedSignatures: [anyTeamTool])),
        FAARuleFixture(name: "wildcard team signature with valid signing", rule: FAARule(protectedPathPrefix: secrets, allowedSignatures: [anyTeamTool], requireValidSigning: true)),
        FAARuleFixture(name: "wildcard team ancestor signature with valid signing", rule: FAARule(
            protectedPathPrefix: secrets,
            allowedAncestorSignatures: [anyTeamTool],
            requireValidSigning: true
        )),
    ]
}
