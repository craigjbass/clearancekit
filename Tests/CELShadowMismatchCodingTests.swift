//
//  CELShadowMismatchCodingTests.swift
//  clearancekitTests
//

import Foundation
import Testing

@Suite("CEL shadow record secure coding")
struct CELShadowMismatchCodingTests {
    @Test("a mismatch survives a secure-coding round trip")
    func mismatchRoundTrips() throws {
        let original = makeMismatch(secondaryPath: "/tmp/b", celError: nil, celAppliesSource: "process.path == \"/bin/ls\"")
        let decoded = try roundTrip(original)

        #expect(decoded.timestamp == original.timestamp)
        #expect(decoded.correlationID == original.correlationID)
        #expect(decoded.ruleID == original.ruleID)
        #expect(decoded.rulePathPattern == "/tmp/**")
        #expect(decoded.ruleSource == "user")
        #expect(decoded.currentDecisionKind == "allowed")
        #expect(decoded.celDecisionKind == "denied")
        #expect(decoded.celError == nil)
        #expect(decoded.operation == "rename")
        #expect(decoded.accessKind == "write")
        #expect(decoded.path == "/tmp/a")
        #expect(decoded.secondaryPath == "/tmp/b")
        #expect(decoded.processPath == "/bin/cp")
        #expect(decoded.processSignature == "team:com.example")
        #expect(decoded.responsibleProcessPath == "/bin/zsh")
        #expect(decoded.responsibleProcessSignature == "unknown")
        #expect(decoded.celAppliesSource == "process.path == \"/bin/ls\"")
        #expect(decoded.celEvaluationSource == "DENY")
    }

    @Test("absent optional fields stay nil after a round trip")
    func absentOptionalsStayNil() throws {
        let decoded = try roundTrip(makeMismatch(secondaryPath: nil, celError: "cost limit", celAppliesSource: nil, celEvaluationSource: nil))

        #expect(decoded.secondaryPath == nil)
        #expect(decoded.celAppliesSource == nil)
        #expect(decoded.celEvaluationSource == nil)
        #expect(decoded.celError == "cost limit")
    }

    @Test("decision kinds store the display strings")
    func decisionKindsStoreDisplayStrings() {
        let kinds: [CELShadowDecisionKind] = [.allowed, .denied, .requiresAuthorization, .noRuleApplies, .error]

        #expect(kinds.map(\.rawValue) == ["allowed", "denied", "requiresAuthorization", "noRuleApplies", "error"])
    }

    @Test("a compile failure survives a secure-coding round trip")
    func compileFailureRoundTrips() throws {
        let ruleID = UUID()
        let original = CELShadowCompileFailure(ruleID: ruleID, rulePath: "/tmp/**", stage: .typeCheck, errorText: "bad type")
        let archive = try NSKeyedArchiver.archivedData(withRootObject: original, requiringSecureCoding: true)
        let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(ofClasses: [CELShadowCompileFailure.self], from: archive) as? CELShadowCompileFailure)

        #expect(decoded.ruleID == ruleID)
        #expect(decoded.rulePath == "/tmp/**")
        #expect(decoded.stage == "typeCheck")
        #expect(decoded.errorText == "bad type")
    }

    @Test("compile stages store the display strings")
    func compileStagesStoreDisplayStrings() {
        let stages: [CELShadowCompileStage] = [.translation, .typeCheck, .costLimit]

        #expect(stages.map(\.rawValue) == ["translation", "typeCheck", "costLimit"])
    }

    private func roundTrip(_ mismatch: CELShadowMismatch) throws -> CELShadowMismatch {
        let archive = try NSKeyedArchiver.archivedData(withRootObject: mismatch, requiringSecureCoding: true)
        return try #require(try NSKeyedUnarchiver.unarchivedObject(ofClasses: [CELShadowMismatch.self], from: archive) as? CELShadowMismatch)
    }

    private func makeMismatch(secondaryPath: String?, celError: String?, celAppliesSource: String?, celEvaluationSource: String? = "DENY") -> CELShadowMismatch {
        CELShadowMismatch(
            timestamp: Date(timeIntervalSince1970: 1_700_000_000),
            correlationID: UUID(),
            ruleID: UUID(),
            rulePathPattern: "/tmp/**",
            ruleSource: "user",
            currentDecisionKind: .allowed,
            celDecisionKind: .denied,
            celError: celError,
            operation: "rename",
            accessKind: "write",
            path: "/tmp/a",
            secondaryPath: secondaryPath,
            processPath: "/bin/cp",
            processSignature: "team:com.example",
            responsibleProcessPath: "/bin/zsh",
            responsibleProcessSignature: "unknown",
            celAppliesSource: celAppliesSource,
            celEvaluationSource: celEvaluationSource
        )
    }
}
