//
//  XPCServer.swift
//  opfilter
//
//  Thin coordinator: sets up the XPC listener, wires PolicyRepository,
//  EventBroadcaster, FAAFilterInteractor, JailFilterInteractor, and ESInboundAdapter together.
//
//  The listener starts immediately on init/start() with just the broadcaster, so the GUI
//  can connect during opfilter startup. Once all dependencies are ready, configure(_:)
//  sets the ServerContext and pushes initial state to any clients that connected early.
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "xpc-server")

private let jailEnabledFile = URL(fileURLWithPath: "/Library/Application Support/clearancekit/jail-enabled")

final class XPCServer: NSObject, @unchecked Sendable {

    // MARK: - ServerContext

    /// All dependencies that become available after the initial process-tree scan
    /// and policy loading. Passed in via configure(_:) once startup completes.
    struct ServerContext {
        let processTree: ProcessTreeProtocol
        let policyRepository: PolicyRepository
        let faaInteractor: FAAFilterInteractor
        let jailInteractor: JailFilterInteractor
        let celShadowEvaluator: CELShadowEvaluator
        let adapter: ESInboundAdapter
        let jailAdapter: ESJailAdapter
        let managedAuditLogSensitiveFieldsLoader: ManagedAuditLogSensitiveFieldsLoader
        let managedAuditLogAllowDecisionsLoader: ManagedAuditLogAllowDecisionsLoader
    }

    // MARK: - Stored state

    private var listener: NSXPCListener?
    private let broadcaster: EventBroadcaster
    private let metricsBroadcaster: MetricsBroadcaster
    private let celShadowBroadcaster: CELShadowMismatchBroadcaster
    private let celRuleBroadcaster: CELRuleBroadcaster
    fileprivate let serverQueue: DispatchQueue
    /// Protected by contextLock so it can be read from main.swift after configure()
    /// without waiting for the serverQueue dispatch to complete.
    private let contextLock = OSAllocatedUnfairLock<ServerContext?>(initialState: nil)
    private var context: ServerContext? { contextLock.withLock { $0 } }
    /// The deciding policy that the filter enforces. The CEL rule list state
    /// reads its compile failures from any queue.
    private let decidingPolicyLock = OSAllocatedUnfairLock<CELDecidingPolicy?>(initialState: nil)
    fileprivate var contextForProxy: ServerContext? { context }

    // MARK: - Init

    init(
        broadcaster: EventBroadcaster,
        metricsBroadcaster: MetricsBroadcaster,
        celShadowBroadcaster: CELShadowMismatchBroadcaster,
        celRuleBroadcaster: CELRuleBroadcaster,
        serverQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.xpc-server", qos: .userInitiated)
    ) {
        self.broadcaster = broadcaster
        self.metricsBroadcaster = metricsBroadcaster
        self.celShadowBroadcaster = celShadowBroadcaster
        self.celRuleBroadcaster = celRuleBroadcaster
        self.serverQueue = serverQueue
        super.init()
    }

    // MARK: - Lifecycle

    func start() {
        listener = NSXPCListener(machServiceName: XPCConstants.serviceName)
        listener?.delegate = self
        listener?.resume()
    }

    /// Called once all dependencies are initialised. Sets the server context and
    /// the initial deciding policy, then pushes the initial policy snapshot to any
    /// GUI clients that connected early.
    func configure(_ context: ServerContext, initialDecidingPolicy: CELDecidingPolicy) {
        decidingPolicyLock.withLock { $0 = initialDecidingPolicy }
        contextLock.withLock { $0 = context }
        serverQueue.async { [self] in
            broadcaster.broadcastToAllClients { [self] proxy in
                pushPolicySnapshot(to: proxy, context: context)
            }
            celRuleBroadcaster.broadcastCurrentState()
        }
    }

    // MARK: - Event broadcasting

    func handleXProtectChange() {
        serverQueue.async { [self] in
            guard let context else { return logNotConfigured("handleXProtectChange") }
            let reloaded = enumerateXProtectEntries()
            guard context.policyRepository.updateXProtectEntries(reloaded) else { return }
            applyAllowlistToFilter()
        }
    }

    func handleEvent(_ event: FolderOpenEvent) {
        serverQueue.async { [self] in
            broadcaster.broadcast(event)
        }
    }

    func handleTamperEvent(_ event: TamperAttemptEvent) {
        serverQueue.async { [self] in
            broadcaster.broadcast(event)
        }
    }

    func pushMetrics(_ metrics: PipelineMetrics, jail: JailMetrics, shadow: CELShadowMetrics, timestamp: Date) {
        let snapshot = PipelineMetricsSnapshot(
            eventBufferEnqueueCount: metrics.eventBufferEnqueueCount,
            eventBufferDropCount:    metrics.eventBufferDropCount,
            hotPathProcessedCount:   metrics.hotPathProcessedCount,
            hotPathRespondedCount:   metrics.hotPathRespondedCount,
            slowQueueEnqueueCount:   metrics.slowQueueEnqueueCount,
            slowQueueDropCount:      metrics.slowQueueDropCount,
            slowPathProcessedCount:  metrics.slowPathProcessedCount,
            jailEvaluatedCount:      jail.jailEvaluatedCount,
            jailDenyCount:           jail.jailDenyCount,
            shadowEvaluatedCount: shadow.shadowEvaluatedCount,
            shadowMismatchCount: shadow.shadowMismatchCount,
            shadowErrorCount: shadow.shadowErrorCount,
            shadowDropCount: shadow.shadowDropCount,
            shadowCompileFailureCount: shadow.shadowCompileFailureCount,
            shadowCELOnlyCount: shadow.shadowCELOnlyCount,
            shadowEvaluationNanoseconds: shadow.shadowEvaluationNanoseconds,
            currentEngineEvaluationNanoseconds: shadow.currentEngineEvaluationNanoseconds,
            activeRuleCount: shadow.activeRuleCount,
            ruleAllowsCached: metrics.ruleAllowsCached,
            ruleAllowsUncached: metrics.ruleAllowsUncached,
            timestamp:               timestamp
        )
        serverQueue.async { [self] in
            metricsBroadcaster.broadcast(snapshot)
        }
    }

    // MARK: - Jail adapter lifecycle

    var isJailEnabled: Bool {
        FileManager.default.fileExists(atPath: jailEnabledFile.path)
    }

    func startJailAdapterIfEnabled() {
        guard isJailEnabled else { return }
        guard let context else { return logNotConfigured("startJailAdapterIfEnabled") }
        let rules = context.policyRepository.mergedJailRules()
        context.jailAdapter.start(initialRules: rules)
    }

    fileprivate func setJailEnabled(_ enabled: Bool) -> ServerMutationOutcome {
        guard let context else { return notConfigured("setJailEnabled") }
        let flagWrite = enabled ? createJailEnabledFlag() : removeJailEnabledFlag()
        guard flagWrite == .applied else { return flagWrite }
        if enabled {
            context.jailAdapter.start(initialRules: context.policyRepository.mergedJailRules())
        } else {
            context.jailAdapter.stop()
        }
        broadcaster.broadcastToAllClients { $0.jailEnabledUpdated(enabled) }
        return .applied
    }

    private func createJailEnabledFlag() -> ServerMutationOutcome {
        guard FileManager.default.createFile(atPath: jailEnabledFile.path, contents: nil) else {
            logger.error("XPCServer: setJailEnabled rejected — failed to create the jail-enabled flag file, so the jail state does not change")
            return .jailFlagWriteFailed
        }
        return .applied
    }

    private func removeJailEnabledFlag() -> ServerMutationOutcome {
        do {
            try FileManager.default.removeItem(at: jailEnabledFile)
            return .applied
        } catch CocoaError.fileNoSuchFile {
            return .applied
        } catch let error as CocoaError {
            logger.error("XPCServer: setJailEnabled rejected — failed to remove the jail-enabled flag file, so the jail state does not change: \(String(describing: error), privacy: .private)")
            return .jailFlagWriteFailed
        } catch {
            logger.fault("XPCServer: setJailEnabled rejected — removing the jail-enabled flag file failed with an error that is not a CocoaError, so the jail state does not change: \(String(describing: error), privacy: .private)")
            return .jailFlagWriteFailed
        }
    }

    fileprivate func setMCPEnabled(_ enabled: Bool) -> ServerMutationOutcome {
        guard let context else { return notConfigured("setMCPEnabled") }
        context.policyRepository.setMCPEnabled(enabled)
        broadcaster.broadcastToAllClients { $0.mcpEnabledUpdated(enabled) }
        return .applied
    }

    fileprivate func setBundleProtectionEnabled(_ enabled: Bool) -> ServerMutationOutcome {
        guard let context else { return notConfigured("setBundleProtectionEnabled") }
        context.policyRepository.setBundleProtectionEnabled(enabled)
        context.faaInteractor.bundleProtectionSettingChanged()
        context.adapter.clearCache()
        broadcaster.broadcastToAllClients { $0.bundleProtectionEnabledUpdated(enabled) }
        return .applied
    }

    fileprivate func setCELShadowModeEnabled(_ enabled: Bool) -> ServerMutationOutcome {
        guard let context else { return notConfigured("setCELShadowModeEnabled") }
        context.policyRepository.setCELShadowModeEnabled(enabled)
        context.celShadowEvaluator.policyChanged(context.faaInteractor.currentPolicy().rules)
        broadcaster.broadcastToAllClients { $0.celShadowModeEnabledUpdated(enabled) }
        return .applied
    }

    fileprivate func setCELEngineDecides(_ enabled: Bool) -> ServerMutationOutcome {
        guard let context else { return notConfigured("setCELEngineDecides") }
        switch context.policyRepository.setCELEngineDecides(enabled) {
        case .saved:
            break
        case .refusedByManagedSetting:
            celRuleBroadcaster.broadcastCurrentState()
            return .refusedByManagedSetting
        }
        applyPolicyToFilter()
        celRuleBroadcaster.broadcastCurrentState()
        return .applied
    }

    fileprivate func setAdvancedModeEnabled(_ enabled: Bool) -> ServerMutationOutcome {
        guard let context else { return notConfigured("setAdvancedModeEnabled") }
        context.policyRepository.setAdvancedModeEnabled(enabled)
        broadcaster.broadcastToAllClients { $0.advancedModeEnabledUpdated(enabled) }
        return .applied
    }

    // MARK: - Filter application

    func currentDecidingPolicy() -> CELDecidingPolicy? {
        decidingPolicyLock.withLock { $0 }
    }

    /// Compiles the deciding policy from the stored rules, stores it, then gives
    /// the filter the policy of the engine that `cel_engine_decides` selects.
    /// Runs only on serverQueue, so each apply reads the newest sources and no
    /// older policy replaces a newer one.
    func applyPolicyToFilter() {
        dispatchPrecondition(condition: .onQueue(serverQueue))
        guard let context else { return logNotConfigured("applyPolicyToFilter") }
        let decidingPolicy = CELDecidingPolicy(context.policyRepository.policySources())
        decidingPolicyLock.withLock { $0 = decidingPolicy }
        logCompileFailures(decidingPolicy.compileFailures)
        let setting = CELEngineSetting(celEngineDecides: context.policyRepository.celEngineDecides)
        let policy = EnforcedPolicy.make(decidingPolicy, setting: setting)
        context.adapter.updatePolicy(policy)
        context.celShadowEvaluator.policyChanged(policy.rules)
    }

    private func logCompileFailures(_ failures: [CELRuleCompileFailure]) {
        for failure in failures {
            logger.error("XPCServer: rule \(failure.ruleID.uuidString, privacy: .public) (\(failure.source.rawValue, privacy: .public)) on \(failure.appliesPath, privacy: .public) failed to compile, enforcement \(String(describing: failure.enforcement), privacy: .public): \(failure.errorText, privacy: .public)")
        }
    }

    func applyAllowlistToFilter() {
        guard let context else { return logNotConfigured("applyAllowlistToFilter") }
        context.faaInteractor.updateAllowlist(context.policyRepository.mergedAllowlist())
        context.faaInteractor.updateAncestorAllowlist(context.policyRepository.mergedAncestorAllowlist())
        context.adapter.clearCache()
        context.jailAdapter.clearCache()
    }

    func applyJailRulesToFilter() {
        guard let context else { return logNotConfigured("applyJailRulesToFilter") }
        let rules = context.policyRepository.mergedJailRules()
        context.jailInteractor.updateJailRules(rules)
        context.jailAdapter.updateJailRules(rules)
    }

    // MARK: - Client registration

    fileprivate func addGUIClient(_ connection: NSXPCConnection) {
        _ = broadcaster.addClient(connection)
        _ = metricsBroadcaster.addClient(connection)
        celShadowBroadcaster.addClient(connection)
        celRuleBroadcaster.addClient(connection)
        guard let context else {
            connection.clientProxy(for: "serviceReady")?.serviceReady(false)
            return
        }
        guard let proxy = connection.clientProxy(for: "policy snapshot") else { return }
        // The pending signature-issue notification is intentionally NOT pushed
        // here. The GUI calls `fetchPendingSignatureIssue` immediately after
        // `registerClient` succeeds; the explicit pull avoids broadcast-timing
        // races where the push could be dropped during connection setup.
        pushPolicySnapshot(to: proxy, context: context)
    }

    fileprivate func removeClient(_ connection: NSXPCConnection) {
        _ = broadcaster.removeClient(connection)
        _ = metricsBroadcaster.removeClient(connection)
        celShadowBroadcaster.removeClient(connection)
        celRuleBroadcaster.removeClient(connection)
    }

    fileprivate func beginAllowStream(for connection: NSXPCConnection) {
        broadcaster.beginAllowStream(for: connection)
    }

    fileprivate func endAllowStream(for connection: NSXPCConnection) {
        broadcaster.endAllowStream(for: connection)
    }

    fileprivate func beginQuietStream(for connection: NSXPCConnection) {
        broadcaster.beginQuietStream(for: connection)
    }

    fileprivate func endQuietStream(for connection: NSXPCConnection) {
        broadcaster.endQuietStream(for: connection)
    }

    fileprivate func beginMetricsStream(for connection: NSXPCConnection) {
        metricsBroadcaster.beginStream(for: connection)
    }

    fileprivate func endMetricsStream(for connection: NSXPCConnection) {
        metricsBroadcaster.endStream(for: connection)
    }

    fileprivate func beginCELShadowStream(for connection: NSXPCConnection) -> CELShadowStreamState {
        celShadowBroadcaster.beginStream(for: connection)
    }

    fileprivate func endCELShadowStream(for connection: NSXPCConnection) {
        celShadowBroadcaster.endStream(for: connection)
    }

    fileprivate func beginCELRuleStream(for connection: NSXPCConnection) -> CELRuleListState {
        celRuleBroadcaster.beginStream(for: connection)
    }

    fileprivate func recentEvents(for connection: NSXPCConnection) -> [FolderOpenEvent] {
        broadcaster.recentEvents(for: connection)
    }

    fileprivate func recentTamperEvents() -> [TamperAttemptEvent] {
        broadcaster.recentTamperEvents()
    }

    // MARK: - Mutation outcome

    private func notConfigured(_ mutation: String) -> ServerMutationOutcome {
        logNotConfigured(mutation)
        return .notConfigured
    }

    private func logNotConfigured(_ operation: String) {
        logger.error("XPCServer: \(operation, privacy: .public) rejected — the server is not configured yet")
    }

    // MARK: - Rule mutations

    fileprivate func applyAddRule(_ rule: FAARule) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyAddRule") }
        let outcome = ServerMutationOutcome(ruleSave: context.policyRepository.addRule(rule))
        guard outcome == .applied else { return outcome }
        applyPolicyToFilter()
        broadcaster.broadcastToAllClients { $0.userRulesUpdated(context.policyRepository.encodedUserRules()) }
        return .applied
    }

    fileprivate func applyUpdateRule(_ rule: FAARule) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyUpdateRule") }
        let outcome = ServerMutationOutcome(ruleSave: context.policyRepository.updateRule(rule))
        guard outcome == .applied else { return outcome }
        applyPolicyToFilter()
        broadcaster.broadcastToAllClients { $0.userRulesUpdated(context.policyRepository.encodedUserRules()) }
        return .applied
    }

    fileprivate func applyRemoveRule(ruleID: UUID) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyRemoveRule") }
        context.policyRepository.removeRule(ruleID: ruleID)
        applyPolicyToFilter()
        broadcaster.broadcastToAllClients { $0.userRulesUpdated(context.policyRepository.encodedUserRules()) }
        return .applied
    }

    // MARK: - CEL rule mutations

    fileprivate func applyAddCELRule(_ definition: CELRuleDefinition) -> CELRuleSaveOutcome {
        guard let context else { return celRuleNotConfigured("applyAddCELRule") }
        return applyCELRuleSave(context.policyRepository.addCELRule(definition))
    }

    fileprivate func applyUpdateCELRule(_ definition: CELRuleDefinition) -> CELRuleSaveOutcome {
        guard let context else { return celRuleNotConfigured("applyUpdateCELRule") }
        return applyCELRuleSave(context.policyRepository.updateCELRule(definition))
    }

    private func applyCELRuleSave(_ saveResult: CELRuleSaveResult) -> CELRuleSaveOutcome {
        let outcome = CELRuleSaveOutcome(saveResult: saveResult)
        guard outcome.kind == .saved else { return outcome }
        applyPolicyToFilter()
        celRuleBroadcaster.broadcastCurrentState()
        return outcome
    }

    fileprivate func applyRemoveCELRule(ruleID: UUID) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyRemoveCELRule") }
        context.policyRepository.removeCELRule(ruleID: ruleID)
        applyPolicyToFilter()
        celRuleBroadcaster.broadcastCurrentState()
        return .applied
    }

    private func celRuleNotConfigured(_ mutation: String) -> CELRuleSaveOutcome {
        logNotConfigured(mutation)
        return CELRuleSaveOutcome(kind: .notConfigured)
    }

    // MARK: - Allowlist mutations

    fileprivate func applyAddAllowlistEntry(_ entry: AllowlistEntry) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyAddAllowlistEntry") }
        guard context.policyRepository.addAllowlistEntry(entry) == .added else { return .duplicateID }
        applyAllowlistToFilter()
        broadcaster.broadcastToAllClients { $0.userAllowlistUpdated(context.policyRepository.encodedUserAllowlist()) }
        return .applied
    }

    fileprivate func applyRemoveAllowlistEntry(entryID: UUID) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyRemoveAllowlistEntry") }
        context.policyRepository.removeAllowlistEntry(entryID: entryID)
        applyAllowlistToFilter()
        broadcaster.broadcastToAllClients { $0.userAllowlistUpdated(context.policyRepository.encodedUserAllowlist()) }
        return .applied
    }

    // MARK: - Ancestor allowlist mutations

    fileprivate func applyAddAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyAddAncestorAllowlistEntry") }
        guard context.policyRepository.addAncestorAllowlistEntry(entry) == .added else { return .duplicateID }
        applyAllowlistToFilter()
        broadcaster.broadcastToAllClients { $0.userAncestorAllowlistUpdated(context.policyRepository.encodedUserAncestorAllowlist()) }
        return .applied
    }

    fileprivate func applyRemoveAncestorAllowlistEntry(entryID: UUID) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyRemoveAncestorAllowlistEntry") }
        context.policyRepository.removeAncestorAllowlistEntry(entryID: entryID)
        applyAllowlistToFilter()
        broadcaster.broadcastToAllClients { $0.userAncestorAllowlistUpdated(context.policyRepository.encodedUserAncestorAllowlist()) }
        return .applied
    }

    // MARK: - Quiet list mutations

    fileprivate func applyAddQuietListEntry(_ entry: QuietListEntry) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyAddQuietListEntry") }
        guard context.policyRepository.addQuietListEntry(entry) == .added else { return .duplicateID }
        broadcaster.broadcastToAllClients { $0.quietListUpdated(context.policyRepository.encodedUserQuietList()) }
        return .applied
    }

    fileprivate func applyRemoveQuietListEntry(entryID: UUID) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyRemoveQuietListEntry") }
        context.policyRepository.removeQuietListEntry(entryID: entryID)
        broadcaster.broadcastToAllClients { $0.quietListUpdated(context.policyRepository.encodedUserQuietList()) }
        return .applied
    }

    // MARK: - Jail rule mutations

    fileprivate func applyAddJailRule(_ rule: JailRule) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyAddJailRule") }
        guard context.policyRepository.addJailRule(rule) == .added else { return .duplicateID }
        applyJailRulesToFilter()
        context.adapter.clearCache()
        broadcaster.broadcastToAllClients { $0.userJailRulesUpdated(context.policyRepository.encodedUserJailRules()) }
        return .applied
    }

    fileprivate func applyUpdateJailRule(_ rule: JailRule) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyUpdateJailRule") }
        context.policyRepository.updateJailRule(rule)
        applyJailRulesToFilter()
        context.adapter.clearCache()
        broadcaster.broadcastToAllClients { $0.userJailRulesUpdated(context.policyRepository.encodedUserJailRules()) }
        return .applied
    }

    fileprivate func applyRemoveJailRule(ruleID: UUID) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applyRemoveJailRule") }
        context.policyRepository.removeJailRule(ruleID: ruleID)
        applyJailRulesToFilter()
        context.adapter.clearCache()
        broadcaster.broadcastToAllClients { $0.userJailRulesUpdated(context.policyRepository.encodedUserJailRules()) }
        return .applied
    }

    // MARK: - Bundle updater signature mutations

    fileprivate func applySaveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applySaveBundleUpdaterSignatures") }
        context.policyRepository.setBundleUpdaterSignatures(signatures)
        broadcaster.broadcastToAllClients { $0.bundleUpdaterSignaturesUpdated(context.policyRepository.encodedBundleUpdaterSignatures()) }
        return .applied
    }

    // MARK: - Disabled baseline allowlist mutations

    fileprivate func applySaveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) -> ServerMutationOutcome {
        guard let context else { return notConfigured("applySaveUserDisabledBaselineSigningIDs") }
        context.policyRepository.setUserDisabledBaselineSigningIDs(signingIDs)
        applyAllowlistToFilter()
        broadcaster.broadcastToAllClients { $0.disabledBaselineAllowlistUpdated(context.policyRepository.encodedDisabledBaselineAllowlist()) }
        return .applied
    }

    // MARK: - Audit log privacy mutations

    fileprivate func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) -> AuditLogPrivacyChangeOutcome {
        guard let context else {
            logger.error("XPCServer: setAuditLogSensitiveFields rejected — the server is not configured yet")
            return .serviceNotConfigured
        }
        context.policyRepository.setUserAuditLogSensitiveFields(sensitiveFields)
        broadcaster.broadcastToAllClients { $0.auditLogPrivacyUpdated(context.policyRepository.encodedAuditLogPrivacySetting()) }
        return .applied
    }

    // MARK: - Audit log allow decisions mutations

    fileprivate func setAuditLogAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) -> AuditLogAllowDecisionsChangeOutcome {
        guard let context else {
            logger.error("XPCServer: setAuditLogAllowDecisions rejected — the server is not configured yet")
            return .serviceNotConfigured
        }
        context.policyRepository.setUserAuditLogAllowDecisions(allowDecisions)
        context.adapter.clearCache()
        broadcaster.broadcastToAllClients { $0.auditLogAllowDecisionsUpdated(context.policyRepository.encodedAuditLogAllowDecisionsSetting()) }
        return .applied
    }

    // MARK: - MCP quiet list tools mutations

    fileprivate func setMCPQuietListToolsAccess(_ access: MCPQuietListToolsAccess) -> MCPQuietListToolsChangeOutcome {
        guard let context else {
            logger.error("XPCServer: setMCPQuietListToolsAccess rejected — the server is not configured yet")
            return .serviceNotConfigured
        }
        context.policyRepository.setMCPQuietListToolsAccess(access)
        broadcaster.broadcastToAllClients { $0.mcpQuietListToolsAccessUpdated(context.policyRepository.encodedMCPQuietListToolsAccess()) }
        return .applied
    }

    // MARK: - Jailed process query

    /// Sends the active jailed processes to each client that began the stream.
    /// The jail adapter calls this through a CoalescingChangeNotifier, so a burst
    /// of process exits sends one push.
    func pushActiveJailedProcesses() {
        serverQueue.async { [self] in
            guard broadcaster.hasActiveJailedProcessStreamClients else { return }
            broadcaster.broadcastActiveJailedProcesses(activeJailedProcesses())
        }
    }

    fileprivate func beginActiveJailedProcessStream(for connection: NSXPCConnection) -> [RunningProcessInfo] {
        broadcaster.beginActiveJailedProcessStream(for: connection)
        return activeJailedProcesses()
    }

    fileprivate func activeJailedProcesses() -> [RunningProcessInfo] {
        guard let context else {
            logger.error("XPCServer: fetchActiveJailedProcesses replied with no processes — the server is not configured yet")
            return []
        }
        return ProcessEnumerator.enumerate(pids: context.jailAdapter.activeJailedPIDs())
    }

    // MARK: - Process tree snapshot

    fileprivate func processTreeSnapshot() -> [RunningProcessInfo] {
        guard let context else {
            logger.error("XPCServer: fetchProcessTree replied with no processes — the server is not configured yet")
            return []
        }
        return context.processTree.allRecords().map(runningProcessInfo(from:))
    }

    fileprivate func runningProcessList() -> [RunningProcessInfo] {
        guard let context else {
            logger.error("XPCServer: fetchProcessList replied with no processes — the server is not configured yet")
            return []
        }
        return context.processTree.allRecords()
            .filter { $0.lifecycle == .running }
            .filter { !$0.path.isEmpty }
            .map(runningProcessInfo(from:))
    }

    private func runningProcessInfo(from record: ProcessRecord) -> RunningProcessInfo {
        RunningProcessInfo(
            pid: record.identity.pid,
            pidVersion: record.identity.pidVersion,
            parentPID: record.parentIdentity.pid,
            parentPIDVersion: record.parentIdentity.pidVersion,
            path: record.path,
            teamID: record.teamID,
            signingID: record.signingID,
            uid: record.uid,
            gid: record.gid,
            lifecycle: record.lifecycle
        )
    }

    // MARK: - Discovery mode

    fileprivate func beginDiscovery() {
        guard let context else { return logNotConfigured("beginDiscovery") }
        context.adapter.setDiscoveryPaths(["/Users"])
    }

    fileprivate func endDiscovery() {
        guard let context else { return logNotConfigured("endDiscovery") }
        context.adapter.setDiscoveryPaths([])
    }

    // MARK: - Signature issue resolution

    fileprivate func resolveSignatureIssue(_ decision: SignatureIssueDecision) {
        guard let context else { return logNotConfigured("resolveSignatureIssue") }
        context.policyRepository.resolveSignatureIssue(decision)
        applyPolicyToFilter()
        applyAllowlistToFilter()
        applyJailRulesToFilter()
        context.faaInteractor.bundleProtectionSettingChanged()
        context.adapter.clearCache()
        broadcaster.broadcastToAllClients { pushPolicySnapshot(to: $0, context: context) }
        celRuleBroadcaster.broadcastCurrentState()
    }

    // MARK: - Resync

    fileprivate func requestResync(requestingConnection: NSXPCConnection, reply: @escaping () -> Void) {
        serverQueue.async { [self] in
            guard let context else {
                logNotConfigured("requestResync")
                reply()
                return
            }
            let reloadedRules = ManagedPolicyLoader.loadWithSync()
                .resolved(keeping: context.policyRepository.managedRules())
            let reloadedCELRules = ManagedCELRuleLoader.loadWithSync()
                .resolved(keeping: context.policyRepository.managedCELRules())
            let reloadedAllowlist = ManagedAllowlistLoader.loadWithSync()
                .resolved(keeping: context.policyRepository.managedAllowlist())
            let reloadedQuietList = ManagedQuietListLoader.loadWithSync()
                .resolved(keeping: context.policyRepository.managedQuietList())
            let reloadedJailRules = ManagedJailRuleLoader.loadWithSync()
                .resolved(keeping: context.policyRepository.managedJailRules())
            let reloadedXProtect = enumerateXProtectEntries()
            let reloadedDisabledBaseline = ManagedDisabledBaselineAllowlistLoader.loadWithSync()
                .resolved(keeping: context.policyRepository.managedDisabledBaselineSigningIDs())
            let reloadedAuditLogSensitiveFields = context.managedAuditLogSensitiveFieldsLoader.loadWithSync().profileSensitiveFields
            let reloadedAuditLogAllowDecisions = context.managedAuditLogAllowDecisionsLoader.loadWithSync().profileAllowDecisions
            let reloadedCELEngineManagement = ManagedCELEngineDecidesLoader.loadWithSync().profileManagement

            context.policyRepository.resync(
                managedRules: reloadedRules,
                managedCELRules: reloadedCELRules,
                managedAllowlist: reloadedAllowlist,
                managedQuietList: reloadedQuietList,
                managedJailRules: reloadedJailRules,
                xprotectEntries: reloadedXProtect,
                managedDisabledBaselineSigningIDs: reloadedDisabledBaseline,
                managedAuditLogSensitiveFields: reloadedAuditLogSensitiveFields,
                managedAuditLogAllowDecisions: reloadedAuditLogAllowDecisions,
                managedCELEngineManagement: reloadedCELEngineManagement
            )

            applyPolicyToFilter()
            applyAllowlistToFilter()
            applyJailRulesToFilter()
            celRuleBroadcaster.broadcastCurrentState()
            guard let proxy = requestingConnection.clientProxy(for: "policy snapshot") else { reply(); return }
            pushPolicySnapshot(to: proxy, context: context)
            reply()
        }
    }

    // MARK: - Snapshot push

    private func pushPolicySnapshot(to proxy: ClientProtocol, context: ServerContext) {
        proxy.managedRulesUpdated(context.policyRepository.encodedManagedRules())
        proxy.userRulesUpdated(context.policyRepository.encodedUserRules())
        proxy.managedAllowlistUpdated(context.policyRepository.encodedManagedAllowlist())
        proxy.userAllowlistUpdated(context.policyRepository.encodedUserAllowlist())
        proxy.managedAncestorAllowlistUpdated(context.policyRepository.encodedManagedAncestorAllowlist())
        proxy.userAncestorAllowlistUpdated(context.policyRepository.encodedUserAncestorAllowlist())
        proxy.managedQuietListUpdated(context.policyRepository.encodedManagedQuietList())
        proxy.quietListUpdated(context.policyRepository.encodedUserQuietList())
        proxy.managedJailRulesUpdated(context.policyRepository.encodedManagedJailRules())
        proxy.userJailRulesUpdated(context.policyRepository.encodedUserJailRules())
        proxy.jailEnabledUpdated(isJailEnabled)
        proxy.mcpEnabledUpdated(context.policyRepository.mcpEnabled)
        proxy.bundleProtectionEnabledUpdated(context.policyRepository.bundleProtectionEnabled)
        proxy.advancedModeEnabledUpdated(context.policyRepository.advancedModeEnabled)
        proxy.celShadowModeEnabledUpdated(context.policyRepository.celShadowModeEnabled)
        proxy.bundleUpdaterSignaturesUpdated(context.policyRepository.encodedBundleUpdaterSignatures())
        proxy.disabledBaselineAllowlistUpdated(context.policyRepository.encodedDisabledBaselineAllowlist())
        proxy.auditLogPrivacyUpdated(context.policyRepository.encodedAuditLogPrivacySetting())
        proxy.auditLogAllowDecisionsUpdated(context.policyRepository.encodedAuditLogAllowDecisionsSetting())
        proxy.mcpQuietListToolsAccessUpdated(context.policyRepository.encodedMCPQuietListToolsAccess())
        proxy.serviceReady(true)
    }
}

// MARK: - NSXPCListenerDelegate

extension XPCServer: NSXPCListenerDelegate {
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        let exportedInterface = NSXPCInterface(with: ServiceProtocol.self)
        let eventClasses = NSSet(array: [FolderOpenEvent.self, AncestorInfo.self, NSArray.self, NSDate.self, NSString.self, NSUUID.self]) as! Set<AnyHashable>
        exportedInterface.setClasses(
            eventClasses,
            for: #selector(ServiceProtocol.fetchRecentEvents(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        let processInfoClasses = NSSet(array: [NSArray.self, RunningProcessInfo.self]) as! Set<AnyHashable>
        exportedInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.fetchProcessList(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.fetchActiveJailedProcesses(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.beginActiveJailedProcessStream(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.fetchProcessTree(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        let tamperClasses = NSSet(array: [TamperAttemptEvent.self, NSArray.self, NSDate.self, NSUUID.self, NSString.self]) as! Set<AnyHashable>
        exportedInterface.setClasses(
            tamperClasses,
            for: #selector(ServiceProtocol.fetchRecentTamperEvents(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            CELShadowXPCClasses.streamState,
            for: #selector(ServiceProtocol.beginCELShadowStream(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            CELRuleXPCClasses.saveOutcome,
            for: #selector(ServiceProtocol.addCELRule(_:withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            CELRuleXPCClasses.saveOutcome,
            for: #selector(ServiceProtocol.updateCELRule(_:withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        exportedInterface.setClasses(
            CELRuleXPCClasses.listState,
            for: #selector(ServiceProtocol.beginCELRuleStream(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        newConnection.exportedInterface = exportedInterface
        newConnection.exportedObject = ConnectionHandler(server: self, connection: newConnection)

        let remoteInterface = NSXPCInterface(with: ClientProtocol.self)
        remoteInterface.setClasses(
            eventClasses,
            for: #selector(ClientProtocol.folderOpened(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            NSSet(array: [SignatureIssueNotification.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.signatureIssueDetected(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            NSSet(array: [PipelineMetricsSnapshot.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.metricsUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            CELShadowXPCClasses.mismatch,
            for: #selector(ClientProtocol.celShadowMismatchRecorded(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            CELShadowXPCClasses.compileFailures,
            for: #selector(ClientProtocol.celShadowCompileFailuresUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            CELRuleXPCClasses.listState,
            for: #selector(ClientProtocol.celRulesUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            NSSet(array: [TamperAttemptEvent.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.tamperAttemptDenied(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        remoteInterface.setClasses(
            processInfoClasses,
            for: #selector(ClientProtocol.activeJailedProcessesUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        newConnection.remoteObjectInterface = remoteInterface

        newConnection.invalidationHandler = { [weak self, weak newConnection] in
            guard let conn = newConnection, let self else { return }
            serverQueue.async { self.removeClient(conn) }
        }
        newConnection.interruptionHandler = { [weak self, weak newConnection] in
            guard let conn = newConnection, let self else { return }
            serverQueue.async {
                logger.error("XPCServer: Connection interrupted")
                self.removeClient(conn)
            }
        }

        guard ConnectionValidator.validate(newConnection) else {
            logger.error("XPCServer: Rejected connection — validation failed")
            return false
        }

        newConnection.resume()
        return true
    }
}

// MARK: - ConnectionHandler

private final class ConnectionHandler: NSObject, ServiceProtocol {
    weak var server: XPCServer?
    weak var connection: NSXPCConnection?

    init(server: XPCServer, connection: NSXPCConnection) {
        self.server = server
        self.connection = connection
        super.init()
    }

    func registerClient(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.addGUIClient(conn)
            reply(true)
        }
    }

    func unregisterClient(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.removeClient(conn)
            reply(true)
        }
    }

    func fetchRecentEvents(withReply reply: @escaping ([FolderOpenEvent]) -> Void) {
        guard let conn = connection, let server else { reply([]); return }
        server.serverQueue.async {
            reply(server.recentEvents(for: conn))
        }
    }

    func fetchRecentTamperEvents(withReply reply: @escaping ([TamperAttemptEvent]) -> Void) {
        guard let server else { reply([]); return }
        server.serverQueue.async {
            reply(server.recentTamperEvents())
        }
    }

    func fetchVersionInfo(withReply reply: @escaping (NSString) -> Void) {
        reply(BuildInfo.gitHash as NSString)
    }

    func addRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let rule = XPCPayloadDecoder.decode(FAARule.self, from: ruleData, operation: "addRule") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyAddRule(rule)
            reply(outcome.xpcReply)
        }
    }

    func updateRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let rule = XPCPayloadDecoder.decode(FAARule.self, from: ruleData, operation: "updateRule") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyUpdateRule(rule)
            reply(outcome.xpcReply)
        }
    }

    func removeRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.applyRemoveRule(ruleID: ruleID as UUID)
            reply(outcome.xpcReply)
        }
    }

    func addCELRule(_ definition: NSData, withReply reply: @escaping (CELRuleSaveOutcome) -> Void) {
        guard let server else { reply(CELRuleSaveOutcome(kind: .notConfigured)); return }
        guard let rule = XPCPayloadDecoder.decode(CELRuleDefinition.self, from: definition, operation: "addCELRule") else {
            reply(CELRuleSaveOutcome(kind: .invalidPayload))
            return
        }
        server.serverQueue.async {
            reply(server.applyAddCELRule(rule))
        }
    }

    func updateCELRule(_ definition: NSData, withReply reply: @escaping (CELRuleSaveOutcome) -> Void) {
        guard let server else { reply(CELRuleSaveOutcome(kind: .notConfigured)); return }
        guard let rule = XPCPayloadDecoder.decode(CELRuleDefinition.self, from: definition, operation: "updateCELRule") else {
            reply(CELRuleSaveOutcome(kind: .invalidPayload))
            return
        }
        server.serverQueue.async {
            reply(server.applyUpdateCELRule(rule))
        }
    }

    func removeCELRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.applyRemoveCELRule(ruleID: ruleID as UUID)
            reply(outcome.xpcReply)
        }
    }

    func addAllowlistEntry(_ entryData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let entry = XPCPayloadDecoder.decode(AllowlistEntry.self, from: entryData, operation: "addAllowlistEntry") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyAddAllowlistEntry(entry)
            reply(outcome.xpcReply)
        }
    }

    func removeAllowlistEntry(_ entryID: NSUUID, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.applyRemoveAllowlistEntry(entryID: entryID as UUID)
            reply(outcome.xpcReply)
        }
    }

    func addAncestorAllowlistEntry(_ entryData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let entry = XPCPayloadDecoder.decode(AncestorAllowlistEntry.self, from: entryData, operation: "addAncestorAllowlistEntry") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyAddAncestorAllowlistEntry(entry)
            reply(outcome.xpcReply)
        }
    }

    func removeAncestorAllowlistEntry(_ entryID: NSUUID, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.applyRemoveAncestorAllowlistEntry(entryID: entryID as UUID)
            reply(outcome.xpcReply)
        }
    }

    func addQuietListEntry(_ entryData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let entry = XPCPayloadDecoder.decode(QuietListEntry.self, from: entryData, operation: "addQuietListEntry") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyAddQuietListEntry(entry)
            reply(outcome.xpcReply)
        }
    }

    func removeQuietListEntry(_ entryID: NSUUID, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.applyRemoveQuietListEntry(entryID: entryID as UUID)
            reply(outcome.xpcReply)
        }
    }

    func addJailRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let rule = XPCPayloadDecoder.decode(JailRule.self, from: ruleData, operation: "addJailRule") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyAddJailRule(rule)
            reply(outcome.xpcReply)
        }
    }

    func updateJailRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server,
              let rule = XPCPayloadDecoder.decode(JailRule.self, from: ruleData, operation: "updateJailRule") else {
            reply(false)
            return
        }
        server.serverQueue.async {
            let outcome = server.applyUpdateJailRule(rule)
            reply(outcome.xpcReply)
        }
    }

    func removeJailRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.applyRemoveJailRule(ruleID: ruleID as UUID)
            reply(outcome.xpcReply)
        }
    }

    func requestResync(withReply reply: @escaping () -> Void) {
        guard let server, let conn = connection else { reply(); return }
        server.requestResync(requestingConnection: conn, reply: reply)
    }

    func beginDiscovery(withReply reply: @escaping () -> Void) {
        guard let server else { reply(); return }
        server.serverQueue.async {
            server.beginDiscovery()
            reply()
        }
    }

    func endDiscovery(withReply reply: @escaping () -> Void) {
        guard let server else { reply(); return }
        server.serverQueue.async {
            server.endDiscovery()
            reply()
        }
    }

    func beginAllowEventStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.beginAllowStream(for: conn)
            reply(true)
        }
    }

    func endAllowEventStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.endAllowStream(for: conn)
            reply(true)
        }
    }

    func beginQuietEventStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.beginQuietStream(for: conn)
            reply(true)
        }
    }

    func endQuietEventStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.endQuietStream(for: conn)
            reply(true)
        }
    }

    func beginMetricsEventStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.beginMetricsStream(for: conn)
            reply(true)
        }
    }

    func endMetricsEventStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.endMetricsStream(for: conn)
            reply(true)
        }
    }

    func beginCELShadowStream(withReply reply: @escaping (CELShadowStreamState) -> Void) {
        guard let conn = connection, let server else {
            reply(CELShadowStreamState(mismatches: [], compileFailures: []))
            return
        }
        server.serverQueue.async {
            reply(server.beginCELShadowStream(for: conn))
        }
    }

    func endCELShadowStream(withReply reply: @escaping (Bool) -> Void) {
        guard let conn = connection, let server else { reply(false); return }
        server.serverQueue.async {
            server.endCELShadowStream(for: conn)
            reply(true)
        }
    }

    func beginCELRuleStream(withReply reply: @escaping (CELRuleListState) -> Void) {
        guard let conn = connection, let server else {
            reply(CELRuleListState.notConfigured)
            return
        }
        server.serverQueue.async {
            reply(server.beginCELRuleStream(for: conn))
        }
    }

    func fetchProcessList(withReply reply: @escaping ([RunningProcessInfo]) -> Void) {
        guard let server else { reply([]); return }
        server.serverQueue.async {
            reply(server.runningProcessList())
        }
    }

    func fetchActiveJailedProcesses(withReply reply: @escaping ([RunningProcessInfo]) -> Void) {
        guard let server else { reply([]); return }
        server.serverQueue.async {
            reply(server.activeJailedProcesses())
        }
    }

    func beginActiveJailedProcessStream(withReply reply: @escaping ([RunningProcessInfo]) -> Void) {
        guard let conn = connection, let server else { reply([]); return }
        server.serverQueue.async {
            reply(server.beginActiveJailedProcessStream(for: conn))
        }
    }

    func fetchProcessTree(withReply reply: @escaping ([RunningProcessInfo]) -> Void) {
        guard let server else { reply([]); return }
        server.serverQueue.async {
            reply(server.processTreeSnapshot())
        }
    }

    func approveSignatureIssue(withReply reply: @escaping () -> Void) {
        resolveSignatureIssue(.approve, withReply: reply)
    }

    func rejectSignatureIssue(withReply reply: @escaping () -> Void) {
        resolveSignatureIssue(.reject, withReply: reply)
    }

    func resolveSignatureIssue(approved: Bool, withReply reply: @escaping () -> Void) {
        resolveSignatureIssue(approved ? .approve : .reject, withReply: reply)
    }

    private func resolveSignatureIssue(_ decision: SignatureIssueDecision, withReply reply: @escaping () -> Void) {
        guard let server else { reply(); return }
        server.serverQueue.async {
            server.resolveSignatureIssue(decision)
            reply()
        }
    }

    func fetchPendingSignatureIssue(withReply reply: @escaping (SignatureIssueNotification?) -> Void) {
        guard let server else { reply(nil); return }
        server.serverQueue.async {
            guard let context = server.contextForProxy else {
                logger.error("XPCServer: fetchPendingSignatureIssue replied with no issue — the server is not configured yet")
                reply(nil)
                return
            }
            reply(context.policyRepository.pendingSignatureIssueNotification())
        }
    }

    func setJailEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.setJailEnabled(enabled)
            reply(outcome.xpcReply)
        }
    }

    func setMCPEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.setMCPEnabled(enabled)
            reply(outcome.xpcReply)
        }
    }

    func setBundleProtectionEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.setBundleProtectionEnabled(enabled)
            reply(outcome.xpcReply)
        }
    }

    func setAdvancedModeEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.setAdvancedModeEnabled(enabled)
            reply(outcome.xpcReply)
        }
    }

    func setCELShadowModeEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.setCELShadowModeEnabled(enabled)
            reply(outcome.xpcReply)
        }
    }

    func setCELEngineDecides(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        server.serverQueue.async {
            let outcome = server.setCELEngineDecides(enabled)
            reply(outcome.xpcReply)
        }
    }

    func saveBundleUpdaterSignatures(_ signaturesData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        guard let signatures = XPCPayloadDecoder.decode([BundleUpdaterSignature].self, from: signaturesData, operation: "saveBundleUpdaterSignatures") else {
            reply(false); return
        }
        server.serverQueue.async {
            let outcome = server.applySaveBundleUpdaterSignatures(signatures)
            reply(outcome.xpcReply)
        }
    }

    func saveUserDisabledBaselineSigningIDs(_ signingIDsData: NSData, withReply reply: @escaping (Bool) -> Void) {
        guard let server else { reply(false); return }
        guard let signingIDs = XPCPayloadDecoder.decode(Set<String>.self, from: signingIDsData, operation: "saveUserDisabledBaselineSigningIDs") else {
            reply(false); return
        }
        server.serverQueue.async {
            let outcome = server.applySaveUserDisabledBaselineSigningIDs(signingIDs)
            reply(outcome.xpcReply)
        }
    }

    func setAuditLogSensitiveFields(_ sensitiveFieldsData: NSData, withReply reply: @escaping (NSData) -> Void) {
        guard let server else {
            reply(encodedAuditLogPrivacyChangeOutcome(.serviceNotConfigured)); return
        }
        let sensitiveFields: AuditLogSensitiveFields
        do {
            sensitiveFields = try JSONDecoder().decode(AuditLogSensitiveFields.self, from: sensitiveFieldsData as Data)
        } catch let error as DecodingError {
            logger.error("XPCServer: setAuditLogSensitiveFields rejected — the request does not decode: \(String(describing: error), privacy: .private)")
            reply(encodedAuditLogPrivacyChangeOutcome(.malformedRequest)); return
        } catch {
            fatalError("XPCServer: JSONDecoder threw an error that is not a DecodingError: \(error)")
        }
        server.serverQueue.async {
            let outcome = server.setAuditLogSensitiveFields(sensitiveFields)
            reply(encodedAuditLogPrivacyChangeOutcome(outcome))
        }
    }

    func setAuditLogAllowDecisions(_ allowDecisionsData: NSData, withReply reply: @escaping (NSData) -> Void) {
        guard let server else {
            reply(encodedAuditLogAllowDecisionsChangeOutcome(.serviceNotConfigured)); return
        }
        let allowDecisions: AuditLogAllowDecisions
        do {
            allowDecisions = try JSONDecoder().decode(AuditLogAllowDecisions.self, from: allowDecisionsData as Data)
        } catch let error as DecodingError {
            logger.error("XPCServer: setAuditLogAllowDecisions rejected — the request does not decode: \(String(describing: error), privacy: .private)")
            reply(encodedAuditLogAllowDecisionsChangeOutcome(.malformedRequest)); return
        } catch {
            fatalError("XPCServer: JSONDecoder threw an error that is not a DecodingError: \(error)")
        }
        server.serverQueue.async {
            let outcome = server.setAuditLogAllowDecisions(allowDecisions)
            reply(encodedAuditLogAllowDecisionsChangeOutcome(outcome))
        }
    }

    func setMCPQuietListToolsAccess(_ accessData: NSData, withReply reply: @escaping (NSData) -> Void) {
        guard let server else {
            reply(encodedMCPQuietListToolsChangeOutcome(.serviceNotConfigured)); return
        }
        let access: MCPQuietListToolsAccess
        do {
            access = try JSONDecoder().decode(MCPQuietListToolsAccess.self, from: accessData as Data)
        } catch let error as DecodingError {
            logger.error("XPCServer: setMCPQuietListToolsAccess rejected — the request does not decode: \(String(describing: error), privacy: .private)")
            reply(encodedMCPQuietListToolsChangeOutcome(.malformedRequest)); return
        } catch {
            fatalError("XPCServer: JSONDecoder threw an error that is not a DecodingError: \(error)")
        }
        server.serverQueue.async {
            let outcome = server.setMCPQuietListToolsAccess(access)
            reply(encodedMCPQuietListToolsChangeOutcome(outcome))
        }
    }
}

private func encodedMCPQuietListToolsChangeOutcome(_ outcome: MCPQuietListToolsChangeOutcome) -> NSData {
    guard let data = try? JSONEncoder().encode(outcome) else {
        fatalError("XPCServer: Failed to encode an MCP quiet list tools change outcome — this is a bug")
    }
    return data as NSData
}

private func encodedAuditLogAllowDecisionsChangeOutcome(_ outcome: AuditLogAllowDecisionsChangeOutcome) -> NSData {
    guard let data = try? JSONEncoder().encode(outcome) else {
        fatalError("XPCServer: Failed to encode an audit log allow decisions change outcome — this is a bug")
    }
    return data as NSData
}

private func encodedAuditLogPrivacyChangeOutcome(_ outcome: AuditLogPrivacyChangeOutcome) -> NSData {
    guard let data = try? JSONEncoder().encode(outcome) else {
        fatalError("XPCServer: Failed to encode an audit log privacy change outcome — this is a bug")
    }
    return data as NSData
}
