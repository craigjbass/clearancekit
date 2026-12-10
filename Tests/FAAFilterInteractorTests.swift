//
//  FAAFilterInteractorTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - Helpers

private final class FakeProcessTree: @unchecked Sendable, ProcessTreeProtocol {
    private(set) var insertedIdentities: [ProcessIdentity] = []
    private(set) var removedIdentities: [ProcessIdentity] = []
    private(set) var replacedImages: [(previousImage: ProcessIdentity, newImage: ProcessIdentity)] = []
    var ancestorsByIdentity: [ProcessIdentity: [AncestorInfo]] = [:]

    func insert(_ record: ProcessRecord) {
        insertedIdentities.append(record.identity)
    }

    func replaceImage(previousImage: ProcessIdentity, newImage: ProcessRecord) {
        replacedImages.append((previousImage: previousImage, newImage: newImage.identity))
    }

    func remove(identity: ProcessIdentity) {
        removedIdentities.append(identity)
    }

    func contains(identity: ProcessIdentity) -> Bool {
        ancestorsByIdentity[identity] != nil
    }

    func ancestors(of identity: ProcessIdentity) -> [AncestorInfo] {
        ancestorsByIdentity[identity] ?? []
    }

    func record(of identity: ProcessIdentity) -> ProcessRecord? {
        nil
    }

    func allRecords() -> [ProcessRecord] { [] }
}

private struct FAAInteractorHarness {
    let interactor: FAAFilterInteractor
    let pipeline: FileAuthPipeline
}

private func makeFAAInteractor(
    rules: [FAARule] = [],
    allowlist: [AllowlistEntry] = [],
    ancestorAllowlist: [AncestorAllowlistEntry] = [],
    processTree: ProcessTreeProtocol,
    processTreeQueue: DispatchQueue = DispatchQueue(label: "test.process-tree"),
    policyGeneration: PolicyGeneration = PolicyGeneration()
) -> FAAInteractorHarness {
    let allowlistState = AllowlistState(initialAllowlist: allowlist, initialAncestorAllowlist: ancestorAllowlist)
    let postRespondHandler = PostRespondHandler(
        quietListProvider: { [] },
        auditLogger: FakeAuditLogger(),
        auditLogSensitiveFieldsProvider: { .redacted },
        auditLogAllowDecisionsProvider: { .omitted },
        ttyNotifier: FakeTTYNotifier(),
        currentTime: { Date(timeIntervalSince1970: 0) },
        onEvent: { _ in }
    )
    let ref = WeakBox<FAAFilterInteractor>()
    let pipeline = FileAuthPipeline(
        processTree: processTree,
        policyProvider: { ref.value?.currentPolicy() ?? .currentEngine([]) },
        allowlistProvider: { allowlistState.currentAllowlist() },
        ancestorAllowlistProvider: { allowlistState.currentAncestorAllowlist() },
        postRespond: { _, _, _, _ in },
        authorizationHandler: { _, _, _ in Issue.record("unexpected authorization request") },
        shadowEnabled: { true },
        shadowSubmit: { _ in },
        bundleProtectionEvaluator: disabledBundleProtection(),
        auditLogAllowDecisionsProvider: { .omitted },
        policyGeneration: policyGeneration
    )
    let interactor = FAAFilterInteractor(
        initialPolicy: .currentEngine(rules),
        allowlistState: allowlistState,
        processTree: processTree,
        pipeline: pipeline,
        processTreeQueue: processTreeQueue,
        postRespondHandler: postRespondHandler,
        policyGeneration: policyGeneration
    )
    ref.value = interactor
    pipeline.start()
    return FAAInteractorHarness(interactor: interactor, pipeline: pipeline)
}

private func identity(pid: pid_t, version: UInt32 = 1) -> ProcessIdentity {
    ProcessIdentity(pid: pid, pidVersion: version)
}

private func record(pid: pid_t, parentPID: pid_t, path: String) -> ProcessRecord {
    ProcessRecord(
        identity: identity(pid: pid),
        parentIdentity: identity(pid: parentPID),
        path: path,
        teamID: "",
        signingID: "",
        uid: 0,
        gid: 0
    )
}

private func openFileEvent(
    path: String,
    processPath: String = "/usr/bin/test",
    teamID: String = "",
    signingID: String = "",
    accessKind: AccessKind = .write,
    processIdentity: ProcessIdentity? = nil,
    deadline: UInt64 = 0,
    respond: @escaping @Sendable (Bool) -> Void
) -> FileAuthEvent {
    FileAuthEvent(
        correlationID: UUID(),
        operation: .open,
        accessKind: accessKind,
        path: path,
        secondaryPath: nil,
        movedEntryKind: .noDirectory,
        processIdentity: processIdentity ?? identity(pid: 100),
        responsibleIdentity: processIdentity ?? identity(pid: 100),
        processID: 100,
        parentPID: 1,
        parentPIDVersion: 0,
        processPath: processPath,
        teamID: teamID,
        signingID: signingID,
        uid: 501,
        gid: 20,
        ttyPath: nil,
        deadline: deadline,
        respond: { allowed, _ in respond(allowed) }
    )
}

private func openFileEventCapturingCache(
    path: String,
    teamID: String = "",
    signingID: String = "",
    accessKind: AccessKind = .write,
    respond: @escaping @Sendable (Bool, Bool) -> Void
) -> FileAuthEvent {
    FileAuthEvent(
        correlationID: UUID(),
        operation: .open,
        accessKind: accessKind,
        path: path,
        secondaryPath: nil,
        movedEntryKind: .noDirectory,
        processIdentity: identity(pid: 100),
        responsibleIdentity: identity(pid: 100),
        processID: 100,
        parentPID: 1,
        parentPIDVersion: 0,
        processPath: "/usr/bin/test",
        teamID: teamID,
        signingID: signingID,
        uid: 501,
        gid: 20,
        ttyPath: nil,
        deadline: 0,
        respond: respond
    )
}

// MARK: - FAAFilterInteractorTests

@Suite("FAAFilterInteractor")
struct FAAFilterInteractorTests {

    // MARK: - Process tree lifecycle

    @Test("fork event inserts child into process tree")
    func forkInsertsChild() {
        let tree = FakeProcessTree()
        let queue = DispatchQueue(label: "test.process-tree")
        let harness = makeFAAInteractor(processTree: tree, processTreeQueue: queue)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let child = record(pid: 200, parentPID: 100, path: "/usr/bin/child")

        interactor.handleFork(child: child)
        queue.sync {}

        #expect(tree.insertedIdentities == [child.identity])
    }

    @Test("exec event replaces the previous image with the new image in process tree")
    func execReplacesPreviousImage() {
        let tree = FakeProcessTree()
        let queue = DispatchQueue(label: "test.process-tree")
        let harness = makeFAAInteractor(processTree: tree, processTreeQueue: queue)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let previousImage = ProcessIdentity(pid: 200, pidVersion: 1)
        let newImage = ProcessRecord(
            identity: ProcessIdentity(pid: 200, pidVersion: 2),
            parentIdentity: ProcessIdentity(pid: 100, pidVersion: 2),
            path: "/usr/bin/shell",
            teamID: "",
            signingID: "",
            uid: 501,
            gid: 20
        )

        interactor.handleExec(previousImage: previousImage, newImage: newImage)
        queue.sync {}

        #expect(tree.replacedImages.map(\.previousImage) == [previousImage])
        #expect(tree.replacedImages.map(\.newImage) == [newImage.identity])
        #expect(tree.insertedIdentities.isEmpty)
    }

    @Test("exit event removes identity from process tree")
    func exitRemovesIdentity() {
        let tree = FakeProcessTree()
        let queue = DispatchQueue(label: "test.process-tree")
        let harness = makeFAAInteractor(processTree: tree, processTreeQueue: queue)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let processIdentity = identity(pid: 200)

        interactor.handleExit(identity: processIdentity)
        queue.sync {}

        #expect(tree.removedIdentities == [processIdentity])
    }

    // MARK: - FAA decisions

    @Test("openFile with no matching rule allows access")
    func openFileNoRuleAllows() async {
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(path: "/tmp/file.txt") { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == true)
    }

    @Test("openFile allowed by process signature")
    func openFileAllowedBySignature() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
        )
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(rules: [rule], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(
                path: "/protected/data.db",
                teamID: "TEAM1",
                signingID: "com.example.app"
            ) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == true)
    }

    @Test("openFile denied when signature does not match")
    func openFileDeniedBySignatureMismatch() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
        )
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(rules: [rule], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(
                path: "/protected/data.db",
                teamID: "OTHER",
                signingID: "com.other.app"
            ) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == false)
    }

    @Test("openFile allowed when ancestor matches allowed ancestor path")
    func openFileAllowedByAncestorPath() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedAncestorProcessPaths: ["/usr/bin/terminal"]
        )
        let tree = FakeProcessTree()
        tree.ancestorsByIdentity = [identity(pid: 100): [AncestorInfo(path: "/usr/bin/terminal", teamID: "", signingID: "")]]
        let harness = makeFAAInteractor(rules: [rule], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(path: "/protected/file.txt") { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == true)
    }

    @Test("openFile denied when process is not found in tree before deadline")
    func openFileDeniedWhenProcessNotInTree() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedAncestorProcessPaths: ["/usr/bin/terminal"]
        )
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(rules: [rule], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(path: "/protected/file.txt", deadline: 0) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == false)
    }

    @Test("openFile denied when ancestor path does not match")
    func openFileDeniedWhenAncestorPathMismatches() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedAncestorProcessPaths: ["/usr/bin/terminal"]
        )
        let tree = FakeProcessTree()
        tree.ancestorsByIdentity = [identity(pid: 100): [AncestorInfo(path: "/usr/bin/other", teamID: "", signingID: "")]]
        let harness = makeFAAInteractor(rules: [rule], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(path: "/protected/file.txt") { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == false)
    }

    @Test("globally allowlisted process bypasses all rules")
    func globallyAllowlistedProcessAllowed() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
        )
        let allowlistEntry = AllowlistEntry(signingID: "com.example.allowlisted", teamID: "ALLOWLISTED")
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(rules: [rule], allowlist: [allowlistEntry], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(
                path: "/protected/data.db",
                teamID: "ALLOWLISTED",
                signingID: "com.example.allowlisted"
            ) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == true)
    }

    @Test("globally allowlisted process responds with cache enabled")
    func globallyAllowlistedProcessCaches() async {
        let allowlistEntry = AllowlistEntry(signingID: "com.example.allowlisted", teamID: "ALLOWLISTED")
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(allowlist: [allowlistEntry], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let cached: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEventCapturingCache(
                path: "/any/path",
                teamID: "ALLOWLISTED",
                signingID: "com.example.allowlisted"
            ) { _, cache in
                continuation.resume(returning: cache)
            })
        }

        #expect(cached == true)
    }

    @Test("process allowed when ancestor matches ancestor allowlist entry")
    func ancestorAllowlistBypasses() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
        )
        let ancestorEntry = AncestorAllowlistEntry(processPath: "/usr/bin/trusted-shell")
        let tree = FakeProcessTree()
        tree.ancestorsByIdentity = [identity(pid: 100): [AncestorInfo(path: "/usr/bin/trusted-shell", teamID: "", signingID: "")]]
        let harness = makeFAAInteractor(rules: [rule], ancestorAllowlist: [ancestorEntry], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(
                path: "/protected/data.db",
                teamID: "UNRELATED",
                signingID: "com.unrelated.app"
            ) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == true)
    }

    @Test("process denied when ancestor does not match ancestor allowlist")
    func ancestorAllowlistMismatchDenied() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")]
        )
        let ancestorEntry = AncestorAllowlistEntry(processPath: "/usr/bin/trusted-shell")
        let tree = FakeProcessTree()
        tree.ancestorsByIdentity = [identity(pid: 100): [AncestorInfo(path: "/usr/bin/evil-shell", teamID: "", signingID: "")]]
        let harness = makeFAAInteractor(rules: [rule], ancestorAllowlist: [ancestorEntry], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(
                path: "/protected/data.db",
                teamID: "UNRELATED",
                signingID: "com.unrelated.app"
            ) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == false)
    }

    @Test("process path match allows when the process is not in the tree and the deadline has passed")
    func processPathMatchAllowsWithoutProcessInTree() async {
        let rule = FAARule(
            protectedPathPrefix: "/protected",
            source: .user,
            allowedProcessPaths: ["/usr/bin/safe"],
            allowedAncestorProcessPaths: ["/usr/bin/terminal"]
        )
        let tree = FakeProcessTree()
        let harness = makeFAAInteractor(rules: [rule], processTree: tree)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor

        let allowed: Bool = await withCheckedContinuation { continuation in
            interactor.handleFileAuth(openFileEvent(
                path: "/protected/file.txt",
                processPath: "/usr/bin/safe",
                deadline: 0
            ) { result in
                continuation.resume(returning: result)
            })
        }

        #expect(allowed == true)
    }
}

// MARK: - Policy generation

@Suite("FAAFilterInteractor policy generation")
struct FAAFilterInteractorPolicyGenerationTests {
    @Test("a policy update changes the policy generation")
    func policyUpdateChangesGeneration() {
        let policyGeneration = PolicyGeneration()
        let harness = makeFAAInteractor(processTree: FakeProcessTree(), policyGeneration: policyGeneration)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let before = policyGeneration.snapshot()

        interactor.updatePolicy(.currentEngine([]))

        #expect(policyGeneration.snapshot() != before)
    }

    @Test("currentPolicy returns the policy that updatePolicy stores")
    func currentPolicyReturnsUpdatedPolicy() {
        let harness = makeFAAInteractor(processTree: FakeProcessTree())
        defer { harness.pipeline.stop() }
        let rule = FAARule(protectedPathPrefix: "/updated")
        let deciding = CELDecidingPolicy(CELPolicySources(builtinRules: [], managedRules: [], userRules: [rule].map(FAARuleTranslator.definition(for:))))

        harness.interactor.updatePolicy(.cel(deciding, legacyRules: [rule]))

        guard case .cel(let stored, let legacyRules) = harness.interactor.currentPolicy() else {
            Issue.record("expected the CEL policy")
            return
        }
        #expect(stored.policy.rules.map(\.id) == [rule.id])
        #expect(legacyRules == [rule])
    }

    @Test("an allowlist update changes the policy generation")
    func allowlistUpdateChangesGeneration() {
        let policyGeneration = PolicyGeneration()
        let harness = makeFAAInteractor(processTree: FakeProcessTree(), policyGeneration: policyGeneration)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let before = policyGeneration.snapshot()

        interactor.updateAllowlist([])

        #expect(policyGeneration.snapshot() != before)
    }

    @Test("an ancestor allowlist update changes the policy generation")
    func ancestorAllowlistUpdateChangesGeneration() {
        let policyGeneration = PolicyGeneration()
        let harness = makeFAAInteractor(processTree: FakeProcessTree(), policyGeneration: policyGeneration)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let before = policyGeneration.snapshot()

        interactor.updateAncestorAllowlist([])

        #expect(policyGeneration.snapshot() != before)
    }

    @Test("a bundle protection change changes the policy generation")
    func bundleProtectionChangeChangesGeneration() {
        let policyGeneration = PolicyGeneration()
        let harness = makeFAAInteractor(processTree: FakeProcessTree(), policyGeneration: policyGeneration)
        defer { harness.pipeline.stop() }
        let interactor = harness.interactor
        let before = policyGeneration.snapshot()

        interactor.bundleProtectionSettingChanged()

        #expect(policyGeneration.snapshot() != before)
    }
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

private struct FakeAuditLogger: AuditLogging {
    func log(_ decision: PolicyDecision, for fileEvent: FileAuthEvent, ancestors: [AncestorInfo], dwellNanoseconds: UInt64, operationID: UUID, sensitiveFields: AuditLogSensitiveFields) {}
}

private struct FakeTTYNotifier: TTYDenialNotifying {
    func writeDenial(path: String, ttyPath: String?) {}
}
