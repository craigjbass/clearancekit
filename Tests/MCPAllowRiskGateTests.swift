//
//  MCPAllowRiskGateTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private func secretsRule(evaluation: String) -> CELRuleDefinition {
    CELRuleDefinition(
        id: UUID(),
        title: "Secrets",
        ruleDescription: "",
        mitreTechniqueIDs: [],
        appliesPath: "/Users/*/Secrets",
        appliesCondition: nil,
        evaluation: evaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    )
}

private let riskyRule = secretsRule(evaluation: "process.signature in ['apple:com.apple.mdworker_shared'] ? ALLOW : DENY")

private let safeRule = secretsRule(evaluation: "process.signature in ['apple:com.apple.finder'] ? ALLOW : DENY")

private let webKitRule = secretsRule(evaluation: "process.signature in ['apple:com.apple.WebKit.Networking'] ? ALLOW : DENY")

@Suite("requireAllowRiskAcknowledgement")
struct MCPAllowRiskGateTests {
    @Test("the gate uses the CEL allow risk of the definition")
    func gateUsesCELAllowRisk() {
        let risk = allowRisk(for: riskyRule)

        #expect(risk == .spotlightIndexer)
        #expect(throws: MCPToolFailure.allowRiskNotAcknowledged(risk)) {
            try requireAllowRiskAcknowledgement(for: riskyRule, acknowledgement: .notAcknowledged)
        }
    }

    @Test("risky rule with the flag is accepted")
    func riskyRuleWithFlagIsAccepted() {
        #expect(throws: Never.self) {
            try requireAllowRiskAcknowledgement(for: riskyRule, acknowledgement: .acknowledged)
        }
    }

    @Test("rule without the risk is accepted without the flag")
    func safeRuleWithoutFlagIsAccepted() {
        #expect(throws: Never.self) {
            try requireAllowRiskAcknowledgement(for: safeRule, acknowledgement: .notAcknowledged)
        }
    }

    @Test("rule allowing Networking for any responsible process is refused without the flag")
    func webKitRuleIsRefused() {
        #expect(throws: MCPToolFailure.allowRiskNotAcknowledged(.webKitService)) {
            try requireAllowRiskAcknowledgement(for: webKitRule, acknowledgement: .notAcknowledged)
        }
    }

    @Test("rule allowing Networking for any responsible process is accepted with the flag")
    func webKitRuleIsAcceptedWithFlag() {
        #expect(throws: Never.self) {
            try requireAllowRiskAcknowledgement(for: webKitRule, acknowledgement: .acknowledged)
        }
    }

    @Test("refusal names the risk, the parameter and that nothing was saved")
    func refusalTextIsComplete() {
        let message = MCPToolFailure.allowRiskNotAcknowledged(.spotlightIndexer).message

        #expect(message == "The rule was not saved. It allows a Spotlight indexer. Spotlight indexers read files for any user on this Mac. If you allow an indexer, any account can read protected files with `mdimport` and search their contents with `mdfind`. To save the rule anyway, call the tool again with acknowledge_allow_risk: true.")
    }

    @Test("WebKit refusal names the risk and the parameter")
    func webKitRefusalText() {
        let message = MCPToolFailure.allowRiskNotAcknowledged(.webKitService).message

        #expect(message == "The rule was not saved. It allows a WebKit service. Any app that shows web content can use WebKit services to read files this entry allows. To save the rule anyway, call the tool again with acknowledge_allow_risk: true.")
    }
}
