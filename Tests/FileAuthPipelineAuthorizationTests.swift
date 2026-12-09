//
//  FileAuthPipelineAuthorizationTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

// MARK: - FakeAuthPipelineProcessTree

private final class FakeAuthPipelineProcessTree: @unchecked Sendable, ProcessTreeProtocol {
    var recordsByIdentity: [ProcessIdentity: ProcessRecord] = [:]

    func insert(_ record: ProcessRecord) {}
    func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {}
    func remove(identity: ProcessIdentity) {}

    func contains(identity: ProcessIdentity) -> Bool { recordsByIdentity[identity] != nil }
    func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] { [] }
    func record(of identity: ProcessIdentity) -> ProcessRecord? { recordsByIdentity[identity] }
    func allRecords() -> [ProcessRecord] { [] }
}

// MARK: - Helpers

private func authorizationEvent(
    pid: pid_t = 4242,
    pidVersion: UInt32 = 3,
    operation: FileOperation = .open,
    path: String = "/Secrets/file.txt",
    secondaryPath: String? = nil,
    movedEntryKind: MovedEntryKind = .noDirectory,
    teamID: String = "ABCDE12345",
    signingID: String = "com.example.app",
    responsibleIdentity: ProcessIdentity? = nil,
    respond: @escaping @Sendable (Bool, Bool) -> Void
) -> FileAuthEvent {
    FileAuthEvent(
        correlationID: UUID(),
        operation: operation,
        accessKind: .write,
        path: path,
        secondaryPath: secondaryPath,
        movedEntryKind: movedEntryKind,
        processIdentity: ProcessIdentity(pid: pid, pidVersion: pidVersion),
        responsibleIdentity: responsibleIdentity ?? ProcessIdentity(pid: pid, pidVersion: pidVersion),
        processID: pid,
        parentPID: 1,
        parentPIDVersion: 0,
        processPath: "/Apps/Example",
        teamID: teamID,
        signingID: signingID,
        uid: 501,
        gid: 20,
        ttyPath: nil,
        deadline: 0,
        respond: respond
    )
}

private func authorizationRule() -> FAARule {
    FAARule(
        protectedPathPrefix: "/Secrets",
        requiresAuthorization: true,
        authorizationSessionDuration: 300
    )
}

// MARK: - FileAuthPipelineAuthorizationTests

@Suite("FileAuthPipeline authorization routing", .serialized)
struct FileAuthPipelineAuthorizationTests {

    private func directoryMoveRules() -> [FAARule] {
        [
            FAARule(protectedPathPrefix: "/Secrets/First", requiresAuthorization: true, authorizationSessionDuration: 300),
            FAARule(protectedPathPrefix: "/Secrets/Second", requiresAuthorization: true, authorizationSessionDuration: 600),
        ]
    }

    private func directoryMoveEvent(respond: @escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent {
        authorizationEvent(operation: .rename, path: "/Secrets", secondaryPath: "/private/tmp/Secrets", movedEntryKind: .directory, respond: respond)
    }

    @Test("a directory move asks for authorization only for the rules without an active session")
    func directoryMoveAsksOnlyForMissingSessions() {
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 1, parentPIDVersion: 0, ancestors: [], prefix: "/Secrets/First", duration: 300)
        let handlerCalled = DispatchSemaphore(value: 0)
        let requested = OSAllocatedUnfairLock<[AuthorizationSessionRequirement]>(initialState: [])

        let pipeline = FileAuthPipeline(
            processTree: FakeAuthPipelineProcessTree(),
            policyProvider: { .currentEngine(directoryMoveRules()) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationGate: gate,
            authorizationHandler: { _, sessions, _ in
                requested.withLock { $0 = sessions }
                handlerCalled.signal()
            },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryMoveEvent { _, _ in })
        #expect(handlerCalled.wait(timeout: .now() + .seconds(2)) == .success)

        #expect(requested.withLock { $0 } == [AuthorizationSessionRequirement(rulePrefix: "/Secrets/Second", sessionDuration: 600)])
    }

    @Test("a directory move is allowed without a prompt when every rule has an active session")
    func directoryMoveAllowedWhenEverySessionIsActive() {
        let gate = AuthorizationGate(now: Date.init)
        for prefix in ["/Secrets/First", "/Secrets/Second"] {
            gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 1, parentPIDVersion: 0, ancestors: [], prefix: prefix, duration: 300)
        }
        let responded = DispatchSemaphore(value: 0)
        let allowed = OSAllocatedUnfairLock(initialState: false)
        let handlerCalled = OSAllocatedUnfairLock(initialState: false)

        let pipeline = FileAuthPipeline(
            processTree: FakeAuthPipelineProcessTree(),
            policyProvider: { .currentEngine(directoryMoveRules()) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationGate: gate,
            authorizationHandler: { _, _, _ in handlerCalled.withLock { $0 = true } },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(directoryMoveEvent { result, _ in
            allowed.withLock { $0 = result }
            responded.signal()
        })
        #expect(responded.wait(timeout: .now() + .seconds(2)) == .success)

        #expect(allowed.withLock { $0 } == true)
        #expect(handlerCalled.withLock { $0 } == false)
    }

    @Test("event with active session is allowed without calling authorizationHandler")
    func activeSessionAllowsWithoutHandler() {
        let processTree = FakeAuthPipelineProcessTree()
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 1, parentPIDVersion: 0, ancestors: [], prefix: "/Secrets", duration: 300)

        let responded = DispatchSemaphore(value: 0)
        var allowedResult = false
        let postRespondCalled = DispatchSemaphore(value: 0)
        let handlerCalledLock = OSAllocatedUnfairLock(initialState: false)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([authorizationRule()]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationGate: gate,
            authorizationHandler: { _, _, _ in
                handlerCalledLock.withLock { $0 = true }
            },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = authorizationEvent(pid: 4242, pidVersion: 3) { allowed, _ in
            allowedResult = allowed
            responded.signal()
        }

        pipeline.submit(event)

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult == true)
        #expect(handlerCalledLock.withLock { $0 } == false)
    }

    @Test("an allow from an active authorization session is not cached")
    func activeSessionAllowIsNotCached() {
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 1, parentPIDVersion: 0, ancestors: [], prefix: "/Secrets", duration: 300)
        let authorizationRule = CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: "/Secrets",
            appliesCondition: nil,
            evaluation: "REQUIRE_AUTHORIZATION",
            authorizationSessionDuration: 300,
            tests: []
        )
        let policy = EnforcedPolicy.cel(CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: [],
            userCELRules: [authorizationRule]
        )))
        let responded = DispatchSemaphore(value: 0)
        let response = OSAllocatedUnfairLock(initialState: (allowed: false, cache: true))

        let pipeline = FileAuthPipeline(
            processTree: FakeAuthPipelineProcessTree(),
            policyProvider: { policy },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationGate: gate,
            authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
            shadowEnabled: { false },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(authorizationEvent { allowed, cache in
            response.withLock { $0 = (allowed, cache) }
            responded.signal()
        })
        #expect(responded.wait(timeout: .now() + .seconds(10)) == .success)

        #expect(response.withLock { $0.allowed } == true)
        #expect(response.withLock { $0.cache } == false)
    }

    @Test("event with no session calls authorizationHandler with event and session duration")
    func noSessionCallsAuthorizationHandler() {
        let processTree = FakeAuthPipelineProcessTree()
        let gate = AuthorizationGate(now: Date.init)

        let handlerCalled = DispatchSemaphore(value: 0)
        let capturedDuration = OSAllocatedUnfairLock<TimeInterval>(initialState: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([authorizationRule()]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationGate: gate,
            authorizationHandler: { _, sessions, _ in
                capturedDuration.withLock { $0 = sessions.first?.sessionDuration ?? 0 }
                handlerCalled.signal()
            },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        let event = authorizationEvent(pid: 4242, pidVersion: 3) { _, _ in }

        pipeline.submit(event)

        handlerCalled.wait()

        #expect(capturedDuration.withLock { $0 } == 300)
    }

    @Test("Networking event asks for authorization as its responsible process")
    func networkingAuthorizationUsesResponsibleProcess() {
        let processTree = FakeAuthPipelineProcessTree()
        processTree.recordsByIdentity = [safariIdentity: safariRecord()]

        let handlerCalled = DispatchSemaphore(value: 0)
        let capturedSubject = OSAllocatedUnfairLock<AuthorizationSubject?>(initialState: nil)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([authorizationRule()]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationGate: AuthorizationGate(now: Date.init),
            authorizationHandler: { _, _, subject in
                capturedSubject.withLock { $0 = subject }
                handlerCalled.signal()
            },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(networkingEvent { _, _ in })

        handlerCalled.wait()

        let subject = capturedSubject.withLock { $0 }
        #expect(subject?.teamID == appleTeamID)
        #expect(subject?.signingID == "com.apple.Safari")
        #expect(subject?.processPath == "/Applications/Safari.app/Contents/MacOS/Safari")
        #expect(subject?.processIdentity == safariIdentity)
        #expect(subject?.sessionOwnerIdentity == safariIdentity)
        #expect(subject?.checkedProcess == .responsible(ProcessFacts(processPath: "/Applications/Safari.app/Contents/MacOS/Safari", teamID: appleTeamID, signingID: "com.apple.Safari")))
    }

    @Test("Networking event is allowed by an active session of its responsible process")
    func networkingAllowedByResponsibleProcessSession() {
        let processTree = FakeAuthPipelineProcessTree()
        processTree.recordsByIdentity = [safariIdentity: safariRecord()]
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: appleTeamID, signingID: "com.apple.Safari", parentPID: safariIdentity.pid, parentPIDVersion: safariIdentity.pidVersion, ancestors: [], prefix: "/Secrets", duration: 300)

        let responded = DispatchSemaphore(value: 0)
        let postRespondCalled = DispatchSemaphore(value: 0)
        let allowedResult = OSAllocatedUnfairLock(initialState: false)
        let handlerCalledLock = OSAllocatedUnfairLock(initialState: false)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([authorizationRule()]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in postRespondCalled.signal() },
            authorizationGate: gate,
            authorizationHandler: { _, _, _ in
                handlerCalledLock.withLock { $0 = true }
            },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(networkingEvent { allowed, _ in
            allowedResult.withLock { $0 = allowed }
            responded.signal()
        })

        responded.wait()
        postRespondCalled.wait()

        #expect(allowedResult.withLock { $0 } == true)
        #expect(handlerCalledLock.withLock { $0 } == false)
    }

    @Test("Networking event is not allowed by an active session of the Networking process itself")
    func networkingNotAllowedByOwnSession() {
        let processTree = FakeAuthPipelineProcessTree()
        processTree.recordsByIdentity = [safariIdentity: safariRecord()]
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking", parentPID: 1, parentPIDVersion: 0, ancestors: [], prefix: "/Secrets", duration: 300)

        let handlerCalled = DispatchSemaphore(value: 0)

        let pipeline = FileAuthPipeline(
            processTree: processTree,
            policyProvider: { .currentEngine([authorizationRule()]) },
            allowlistProvider: { [] },
            ancestorAllowlistProvider: { [] },
            postRespond: { _, _, _, _ in },
            authorizationGate: gate,
            authorizationHandler: { _, _, _ in handlerCalled.signal() },
            shadowEnabled: { true },
            shadowSubmit: { _ in },
            bundleProtectionEvaluator: disabledBundleProtection(),
            auditLogAllowDecisionsProvider: { .omitted }
        )
        pipeline.start()
        defer { pipeline.stop() }

        pipeline.submit(networkingEvent { _, _ in })

        #expect(handlerCalled.wait(timeout: .now() + .seconds(2)) == .success)
    }
}

private let safariIdentity = ProcessIdentity(pid: 300, pidVersion: 4)
private let safariParentIdentity = ProcessIdentity(pid: 1, pidVersion: 9)

private func safariRecord() -> ProcessRecord {
    ProcessRecord(
        identity: safariIdentity,
        parentIdentity: safariParentIdentity,
        path: "/Applications/Safari.app/Contents/MacOS/Safari",
        teamID: appleTeamID,
        signingID: "com.apple.Safari",
        uid: 501,
        gid: 20
    )
}

private func networkingEvent(respond: @escaping @Sendable (Bool, Bool) -> Void) -> FileAuthEvent {
    authorizationEvent(
        teamID: appleTeamID,
        signingID: "com.apple.WebKit.Networking",
        responsibleIdentity: safariIdentity,
        respond: respond
    )
}

// Bundle protection turned off, so these tests cover the FAA rules only.
private func disabledBundleProtection() -> BundleProtectionEvaluator {
    BundleProtectionEvaluator(
        cache: BundleCodesignCache(
            currentTime: { Date(timeIntervalSince1970: 0) },
            executableEnumerator: { _ in
                Issue.record("bundle protection is off and reads no bundle")
                return []
            },
            signatureReader: { _ in nil }
        ),
        updaterSignaturesProvider: { [] },
        enabledProvider: { false }
    )
}
