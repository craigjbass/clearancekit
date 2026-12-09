//
//  AllowRiskGateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@MainActor
private final class ApplyCounter {
    private(set) var count = 0
    func apply() { count += 1 }
}

@Suite("AllowRiskGate")
@MainActor
struct AllowRiskGateTests {
    @Test("rules are reviewed by protected path and flag only an indexer allow")
    func rulesAreReviewedByProtectedPath() {
        let safeRule = FAARule(
            protectedPathPrefix: "/Users/*/Safe",
            allowedSignatures: [ProcessSignature(teamID: "TEAMID1234", signingID: "com.example.app")]
        )
        let indexerRule = FAARule(
            protectedPathPrefix: "/Users/*/Secrets",
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mds")]
        )

        let items = RiskReviewItem.items(for: [safeRule, indexerRule])

        #expect(items.map(\.label) == ["/Users/*/Safe", "/Users/*/Secrets"])
        #expect(items.map(\.risk) == [.noKnownRisk, .spotlightIndexer])
    }

    @Test("risk review items use the title and the CEL allow risk")
    func celRiskReviewItemsUseTitleAndCELAllowRisk() {
        let safeDefinition = CELRuleDefinition(
            id: UUID(),
            title: "Safe rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Users/*/Safe",
            appliesCondition: nil,
            evaluation: "process.signature in ['TEAMID1234:com.example.app'] ? ALLOW : DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
        let indexerDefinition = CELRuleDefinition(
            id: UUID(),
            title: "Indexer rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Users/*/Secrets",
            appliesCondition: nil,
            evaluation: "process.signature in ['apple:com.apple.mds'] ? ALLOW : DENY",
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )

        let items = RiskReviewItem.items(for: [safeDefinition, indexerDefinition])

        #expect(items.map(\.label) == ["Safe rule", "Indexer rule"])
        #expect(items.map(\.risk) == [allowRisk(for: safeDefinition), .spotlightIndexer])
    }

    @Test("change without risk applies at once")
    func changeWithoutRiskAppliesAtOnce() {
        let gate = AllowRiskGate()
        let counter = ApplyCounter()

        gate.submit([RiskReviewItem(label: "com.apple.finder", risk: .noKnownRisk)], apply: counter.apply)

        #expect(counter.count == 1)
        #expect(gate.pendingChange == nil)
    }

    @Test("risky change waits for confirmation and lists only risky items")
    func riskyChangeWaits() {
        let gate = AllowRiskGate()
        let counter = ApplyCounter()

        gate.submit([
            RiskReviewItem(label: "/Users/*/Safe", risk: .noKnownRisk),
            RiskReviewItem(label: "/Users/*/Secrets", risk: .spotlightIndexer),
        ], apply: counter.apply)

        #expect(counter.count == 0)
        #expect(gate.pendingChange?.riskyLabels == ["/Users/*/Secrets"])
    }

    @Test("change allowing a WebKit service waits for confirmation and names the risk")
    func webKitServiceChangeWaits() {
        let gate = AllowRiskGate()
        let counter = ApplyCounter()

        gate.submit([RiskReviewItem(label: "com.apple.WebKit.Networking", risk: .webKitService)], apply: counter.apply)

        #expect(counter.count == 0)
        #expect(gate.pendingChange?.riskyLabels == ["com.apple.WebKit.Networking"])
        #expect(gate.pendingChange?.risks == [.webKitService])
    }

    @Test("the sheet copy for a WebKit service names web content")
    func webKitServiceCopy() {
        #expect(AllowRiskCopy.body(for: .webKitService) == "Any app that shows web content can use WebKit services to read files this entry allows.")
    }

    @Test("the sheet copy for a responsible process allow names the processes the app starts")
    func responsibleProcessAllowCopy() {
        #expect(AllowRiskCopy.title(for: .responsibleProcessAllow) == "Allow an app and the processes it starts?")
        #expect(AllowRiskCopy.body(for: .responsibleProcessAllow) == "A WebKit service opened this file for this app. If you allow this app, the rule also allows web content loaded by any process the app starts.")
    }

    @Test("the sheet copy for a broad responsible process check names the started processes")
    func broadResponsibleProcessCheckCopy() {
        #expect(AllowRiskCopy.body(for: .broadResponsibleProcessCheck) == "This rule checks processes other than Apple's WebKit services as the app responsible for them. Any process that app starts can then use this rule's access.")
    }

    @Test("the sheet copy for too many identities asks for a manual review")
    func tooManyIdentitiesToCheckCopy() {
        #expect(AllowRiskCopy.title(for: .tooManyIdentitiesToCheck) == "Save a rule that could not be checked?")
        #expect(AllowRiskCopy.body(for: .tooManyIdentitiesToCheck) == "This rule names too many apps and processes for ClearanceKit to check it for known risks. Review the rule yourself before you save it.")
    }

    @Test("allow anyway applies the pending change once and clears it")
    func allowAnywayAppliesOnce() {
        let gate = AllowRiskGate()
        let counter = ApplyCounter()
        gate.submit([RiskReviewItem(label: "com.apple.mds", risk: .spotlightIndexer)], apply: counter.apply)

        gate.allowAnyway()
        gate.allowAnyway()

        #expect(counter.count == 1)
        #expect(gate.pendingChange == nil)
    }

    @Test("cancel clears the pending change without applying it")
    func cancelClearsWithoutApplying() {
        let gate = AllowRiskGate()
        let counter = ApplyCounter()
        gate.submit([RiskReviewItem(label: "com.apple.mds", risk: .spotlightIndexer)], apply: counter.apply)

        gate.cancel()

        #expect(counter.count == 0)
        #expect(gate.pendingChange == nil)
    }
}
