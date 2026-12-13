//
//  CELPolicyAncestryLazinessTests.swift
//  clearancekitTests
//

import Foundation
import Testing
import os

@Suite("CEL policy ancestry reads for a translated FAARule")
struct CELPolicyAncestryLazinessTests {
    private static let protectedPath = "/Users/develop/goal/gold"
    private static let terminalSignature = ProcessSignature(teamID: appleTeamID, signingID: "com.apple.Terminal")
    private static let terminal = CELProcessFacts(path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", teamID: appleTeamID, signingID: "com.apple.Terminal")
    private static let webKitNetworking = CELProcessFacts(
        path: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
        teamID: appleTeamID,
        signingID: "com.apple.WebKit.Networking"
    )
    private static let safari = CELProcessFacts(path: "/Applications/Safari.app/Contents/MacOS/Safari", teamID: appleTeamID, signingID: "com.apple.Safari")
    private static let adHocTool = CELProcessFacts(path: "/tmp/ck-poc", teamID: "", signingID: "ck-poc")

    private final class FakeAncestryProvider: Sendable {
        private let ancestors: [CELProcessFacts]
        private let readCountStorage = OSAllocatedUnfairLock(initialState: 0)

        init(returning ancestors: [CELProcessFacts] = []) {
            self.ancestors = ancestors
        }

        var readCount: Int {
            readCountStorage.withLock { $0 }
        }

        func read() -> [CELProcessFacts] {
            readCountStorage.withLock { $0 += 1 }
            return ancestors
        }
    }

    private func ancestorSignatureRulePolicy() throws -> CELPolicy {
        let rule = FAARule(protectedPathPrefix: "/Users/develop/goal/*", allowedAncestorSignatures: [Self.terminalSignature])
        return CELPolicy(rules: [try FAARuleTranslator.compile(rule).get()])
    }

    private func request(
        process: CELProcessFacts,
        responsible: CELProcessFacts?,
        processAncestors: FakeAncestryProvider,
        responsibleAncestors: FakeAncestryProvider
    ) -> CELPolicyRequest {
        CELPolicyRequest(
            path: Self.protectedPath,
            secondaryPath: nil,
            reach: .singlePath,
            access: .read,
            operation: "open",
            process: process,
            responsible: { responsible },
            processAncestors: processAncestors.read,
            responsibleAncestors: responsibleAncestors.read
        )
    }

    @Test("a WebKit process with a known responsible process does not read the process ancestors")
    func webKitProcessWithKnownResponsibleDoesNotReadProcessAncestors() throws {
        let policy = try ancestorSignatureRulePolicy()
        let processAncestors = FakeAncestryProvider()
        let responsibleAncestors = FakeAncestryProvider(returning: [Self.terminal])

        let decision = policy.decide(request(process: Self.webKitNetworking, responsible: Self.safari, processAncestors: processAncestors, responsibleAncestors: responsibleAncestors))

        #expect(CELPolicyDecisionMapping.policyDecision(decision).isAllowed)
        #expect(processAncestors.readCount == 0)
        #expect(responsibleAncestors.readCount == 1)
    }

    @Test("an unknown responsible process does not read the responsible ancestors")
    func unknownResponsibleDoesNotReadResponsibleAncestors() throws {
        let policy = try ancestorSignatureRulePolicy()
        let processAncestors = FakeAncestryProvider()
        let responsibleAncestors = FakeAncestryProvider(returning: [Self.terminal])

        let decision = policy.decide(request(process: Self.webKitNetworking, responsible: nil, processAncestors: processAncestors, responsibleAncestors: responsibleAncestors))

        #expect(!CELPolicyDecisionMapping.policyDecision(decision).isAllowed)
        #expect(responsibleAncestors.readCount == 0)
    }

    @Test("a rule that checks the process itself does not read the responsible ancestors")
    func processCheckedItselfDoesNotReadResponsibleAncestors() throws {
        let policy = try ancestorSignatureRulePolicy()
        let processAncestors = FakeAncestryProvider(returning: [Self.terminal])
        let responsibleAncestors = FakeAncestryProvider()

        let decision = policy.decide(request(process: Self.adHocTool, responsible: Self.safari, processAncestors: processAncestors, responsibleAncestors: responsibleAncestors))

        #expect(CELPolicyDecisionMapping.policyDecision(decision).isAllowed)
        #expect(responsibleAncestors.readCount == 0)
        #expect(processAncestors.readCount == 1)
    }
}
