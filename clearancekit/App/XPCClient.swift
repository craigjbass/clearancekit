//
//  XPCClient.swift
//  clearancekit
//
//  Created by Craig J. Bass on 26/01/2026.
//

import Foundation
import Combine
import UserNotifications
import os


nonisolated(unsafe) private let logger = Logger(subsystem: "uk.craigbass.clearancekit", category: "xpc-client")

@MainActor
final class XPCClient: NSObject, ObservableObject {
    @Published private(set) var isConnected = false
    @Published private(set) var isServiceReady = false
    @Published private(set) var hasServiceVersionMismatch = false
    @Published private(set) var serviceVersion = ""
    @Published private(set) var serviceBuildCompatibility = ServiceBuildCompatibility.unknown
    @Published private(set) var events: [FolderOpenEvent] = []
    @Published private(set) var tamperEvents: [TamperAttemptEvent] = []
    @Published private(set) var pendingSignatureIssue: PendingSignatureIssue? = nil
    @Published private(set) var metricsHistory: [PipelineMetricsSnapshot] = []
    @Published private(set) var celShadowMismatches: [CELShadowMismatch] = []
    @Published private(set) var celShadowCompileFailures: [CELShadowCompileFailure] = []
    @Published private(set) var mcpEnabled = false
    @Published private(set) var bundleProtectionEnabled = true
    @Published private(set) var advancedModeEnabled = false
    @Published private(set) var celShadowModeEnabled = false
    @Published private(set) var userCELRules: [CELRuleDefinition] = []
    @Published private(set) var managedCELRules: [CELRuleDefinition] = []
    @Published private(set) var celRuleCompileFailures: [CELRuleCompileFailure] = []
    @Published private(set) var celEngineDecides = true
    @Published private(set) var celEngineManagement = CELEngineManagement.userSetting
    @Published private(set) var usesDeprecatedFAAPolicyKey = false
    @Published private(set) var celRuleListAvailability = CELRuleListAvailability.awaitingFirstState
    @Published private(set) var reconnectStatus: ReconnectBackoff.Status = .retrying

    private(set) lazy var activeJailedProcessesStore = ActiveJailedProcessesStore(
        beginStream: { [unowned self] () async throws(ServiceReadError) -> [RunningProcessInfo] in
            try await self.beginActiveJailedProcessStream()
        },
        fetch: { [unowned self] () async throws(ServiceReadError) -> [RunningProcessInfo] in
            try await self.fetchActiveJailedProcesses()
        }
    )

    var shouldResumeAllowEventStream: @MainActor () -> Bool = { false }
    var shouldResumeQuietEventStream: @MainActor () -> Bool = { false }
    var shouldResumeMetricsStream: @MainActor () -> Bool = { false }
    var shouldResumeCELShadowStream: @MainActor () -> Bool = { false }

    private(set) lazy var celShadowStreamSession = CELShadowStreamSession(
        shouldResume: { [unowned self] in self.shouldResumeCELShadowStream() },
        sendBegin: { [unowned self] in self.sendBeginCELShadowStream() },
        sendEnd: { [unowned self] in self.sendEndCELShadowStream() }
    )

    private(set) lazy var celRuleStreamSession = CELRuleStreamSession(
        sendBegin: { [unowned self] in self.sendBeginCELRuleStream() }
    )
    private var celRuleListStateGate = CELRuleListStateGate()

    private var pushReceivers: XPCPushReceivers?
    private var connection: NSXPCConnection?
    private var reconnectTimer: Timer?
    private var reconnectBackoff = ReconnectBackoff.standard
    private static let denyNotificationDebounceInterval: TimeInterval = 30.0
    private var denyNotificationThrottle = DenyNotificationThrottle(debounceInterval: XPCClient.denyNotificationDebounceInterval)
    /// Events buffered since the last flush. Not published — only `events` triggers SwiftUI repaints.
    private var pendingEvents: [FolderOpenEvent] = []
    private var pendingTamperEvents: [TamperAttemptEvent] = []
    private var celShadowMismatchAccumulator = CELShadowMismatchAccumulator()
    var pendingCELShadowMismatchCount: Int { celShadowMismatchAccumulator.pendingCount }

    override init() {
        super.init()
        Task { @MainActor in
            while true {
                // Nothing cancels this loop while the app runs. A cancelled sleep only flushes early.
                try? await Task.sleep(for: .seconds(3))
                self.flushPendingEvents()
                self.flushPendingTamperEvents()
                self.flushPendingCELShadowMismatches()
            }
        }
    }

    private func flushPendingEvents() {
        guard !pendingEvents.isEmpty else { return }
        events = RetainedHistory.keepingNewest(
            EventListMerge.prepending(incoming: pendingEvents, to: events),
            ordered: .newestFirst,
            limit: RetainedHistory.maximumFolderOpenEvents
        )
        pendingEvents.removeAll(keepingCapacity: true)
    }

    func flushPendingCELShadowMismatches() {
        guard celShadowMismatchAccumulator.flush() == .published else { return }
        celShadowMismatches = celShadowMismatchAccumulator.mismatches
    }

    private func resetServiceSession() {
        serviceBuildCompatibility = .unknown
        celShadowStreamSession.connectionStarted()
        celShadowMismatchAccumulator.connectionReset()
        celShadowMismatches = []
        celShadowCompileFailures = []
        celRuleStreamSession.connectionStarted()
        celRuleListStateGate.connectionReset()
        userCELRules = []
        managedCELRules = []
        celRuleCompileFailures = []
        celEngineDecides = true
        celEngineManagement = .userSetting
        usesDeprecatedFAAPolicyKey = false
        celRuleListAvailability = .awaitingFirstState
    }

    private func flushPendingTamperEvents() {
        guard !pendingTamperEvents.isEmpty else { return }
        tamperEvents = RetainedHistory.keepingNewest(
            pendingTamperEvents.reversed() + tamperEvents,
            ordered: .newestFirst,
            limit: RetainedHistory.maximumTamperEvents
        )
        pendingTamperEvents.removeAll(keepingCapacity: true)
    }

    func attachPushReceivers(_ receivers: XPCPushReceivers) {
        pushReceivers = receivers
    }

    private func requirePushReceivers() -> XPCPushReceivers {
        guard let pushReceivers else {
            preconditionFailure("XPCClient: a push arrived before attachPushReceivers(_:)")
        }
        return pushReceivers
    }

    func connect() {
        precondition(pushReceivers != nil, "XPCClient: connect() called before attachPushReceivers(_:)")
        guard connection == nil else { return }

        logger.debug("XPCClient: Connecting to \(XPCConstants.serviceName, privacy: .public)")

        let conn = NSXPCConnection(machServiceName: XPCConstants.serviceName, options: [])
        let eventClasses = NSSet(array: [FolderOpenEvent.self, AncestorInfo.self, NSArray.self, NSDate.self, NSString.self, NSUUID.self]) as! Set<AnyHashable>

        let remoteInterface = NSXPCInterface(with: ServiceProtocol.self)
        remoteInterface.setClasses(
            eventClasses,
            for: #selector(ServiceProtocol.fetchRecentEvents(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        let processInfoClasses = NSSet(array: [NSArray.self, RunningProcessInfo.self]) as! Set<AnyHashable>
        remoteInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.fetchProcessList(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.fetchActiveJailedProcesses(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.beginActiveJailedProcessStream(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            processInfoClasses,
            for: #selector(ServiceProtocol.fetchProcessTree(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        let tamperClasses = NSSet(array: [TamperAttemptEvent.self, NSArray.self, NSDate.self, NSUUID.self, NSString.self]) as! Set<AnyHashable>
        remoteInterface.setClasses(
            tamperClasses,
            for: #selector(ServiceProtocol.fetchRecentTamperEvents(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            NSSet(array: [SignatureIssueNotification.self, NSData.self]) as! Set<AnyHashable>,
            for: #selector(ServiceProtocol.fetchPendingSignatureIssue(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            CELShadowXPCClasses.streamState,
            for: #selector(ServiceProtocol.beginCELShadowStream(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            CELRuleXPCClasses.saveOutcome,
            for: #selector(ServiceProtocol.addCELRule(_:withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            CELRuleXPCClasses.saveOutcome,
            for: #selector(ServiceProtocol.updateCELRule(_:withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        remoteInterface.setClasses(
            CELRuleXPCClasses.listState,
            for: #selector(ServiceProtocol.beginCELRuleStream(withReply:)),
            argumentIndex: 0,
            ofReply: true
        )
        conn.remoteObjectInterface = remoteInterface

        conn.exportedInterface = NSXPCInterface(with: ClientProtocol.self)
        conn.exportedObject = self

        conn.exportedInterface?.setClasses(
            eventClasses,
            for: #selector(ClientProtocol.folderOpened(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            NSSet(array: [SignatureIssueNotification.self, NSData.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.signatureIssueDetected(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            NSSet(array: [PipelineMetricsSnapshot.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.metricsUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            CELShadowXPCClasses.mismatch,
            for: #selector(ClientProtocol.celShadowMismatchRecorded(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            CELShadowXPCClasses.compileFailures,
            for: #selector(ClientProtocol.celShadowCompileFailuresUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            CELRuleXPCClasses.listState,
            for: #selector(ClientProtocol.celRulesUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            NSSet(array: [TamperAttemptEvent.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.tamperAttemptDenied(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            processInfoClasses,
            for: #selector(ClientProtocol.activeJailedProcessesUpdated(_:)),
            argumentIndex: 0,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            NSSet(array: [AncestorInfo.self, NSArray.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.requestAuthorization(processName:signingID:teamID:pid:pidVersion:path:isWrite:remainingSeconds:ancestors:protectedPaths:withReply:)),
            argumentIndex: 8,
            ofReply: false
        )
        conn.exportedInterface?.setClasses(
            NSSet(array: [NSString.self, NSArray.self]) as! Set<AnyHashable>,
            for: #selector(ClientProtocol.requestAuthorization(processName:signingID:teamID:pid:pidVersion:path:isWrite:remainingSeconds:ancestors:protectedPaths:withReply:)),
            argumentIndex: 9,
            ofReply: false
        )

        conn.invalidationHandler = { [weak self] in
            Task { @MainActor in
                self?.handleDisconnection()
            }
        }

        conn.interruptionHandler = { [weak self] in
            Task { @MainActor in
                logger.error("XPCClient: Connection interrupted")
                self?.handleDisconnection()
            }
        }

        conn.resume()
        resetServiceSession()
        connection = conn

        guard let service = conn.remoteObjectProxyWithErrorHandler({ [weak self] error in
            logger.error("XPCClient: Remote object error: \(error.localizedDescription, privacy: .public)")
            Task { @MainActor in
                self?.handleDisconnection()
            }
        }) as? ServiceProtocol else {
            logger.error("XPCClient: Failed to get remote object proxy")
            handleDisconnection()
            return
        }

        service.registerClient { [weak self] success in
            Task { @MainActor in
                if success {
                    logger.debug("XPCClient: Successfully registered with service")
                    self?.isConnected = true
                    self?.hasServiceVersionMismatch = false
                    self?.stopReconnectTimer()
                    self?.resetReconnectBackoff()
                    self?.fetchVersionInfo()
                    self?.requestResync()
                    self?.fetchPendingSignatureIssueAfterConnect()
                    if self?.shouldResumeAllowEventStream() == true {
                        self?.beginAllowEventStream()
                    }
                    if self?.shouldResumeQuietEventStream() == true {
                        self?.beginQuietEventStream()
                    }
                    if self?.shouldResumeMetricsStream() == true {
                        // Reset the ref-count so the resume issues a fresh server-side
                        // subscription rather than being swallowed by stale state.
                        self?.metricsStreamRefCount = 0
                        self?.beginMetricsEventStream()
                    }
                } else {
                    logger.error("XPCClient: Failed to register with service")
                    self?.handleDisconnection()
                }
            }
        }
    }

    func disconnect() {
        stopReconnectTimer()

        if let conn = connection,
           let service = conn.remoteObjectProxy as? ServiceProtocol {
            service.unregisterClient { _ in }
        }

        connection?.invalidate()
        connection = nil
        resetServiceSession()
        isConnected = false
        activeJailedProcessesStore.connectionLost()

        logger.debug("XPCClient: Disconnected")
    }

    private func handleDisconnection() {
        connection?.invalidate()
        connection = nil
        resetServiceSession()
        isConnected = false
        isServiceReady = false
        activeJailedProcessesStore.connectionLost()

        logger.error("XPCClient: Connection lost, scheduling reconnect")
        scheduleReconnect()
    }

    private func handleServiceVersionMismatch() {
        hasServiceVersionMismatch = true
        connection?.invalidate()
        connection = nil
        resetServiceSession()
        isConnected = false
        activeJailedProcessesStore.connectionLost()

        stopReconnectTimer()
        logger.error("XPCClient: Service version mismatch — stopped reconnecting. Reactivate the system extension to resolve.")
    }

    func reconnectAfterExtensionActivation() {
        hasServiceVersionMismatch = false
        resetReconnectBackoff()
        connect()
    }

    private func scheduleReconnect() {
        guard reconnectTimer == nil else { return }

        let delay = reconnectBackoff.nextDelay
        logger.info("XPCClient: reconnecting in \(delay, privacy: .public) s")
        reconnectTimer = Timer.scheduledTimer(withTimeInterval: delay, repeats: false) { [weak self] _ in
            Task { @MainActor in
                self?.attemptReconnect()
            }
        }
    }

    private func attemptReconnect() {
        reconnectTimer = nil
        reconnectBackoff.recordAttempt()
        let status = reconnectBackoff.status
        if status != reconnectStatus, status == .failing {
            logger.error("XPCClient: reconnect still failing — the system extension may not be running")
        }
        reconnectStatus = status
        connect()
    }

    private func resetReconnectBackoff() {
        reconnectBackoff.reset()
        reconnectStatus = reconnectBackoff.status
    }

    private func stopReconnectTimer() {
        reconnectTimer?.invalidate()
        reconnectTimer = nil
    }

    private func fetchVersionInfo() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: fetchVersionInfo error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }

        service.fetchVersionInfo { [weak self] version in
            Task { @MainActor in
                guard let self else { return }
                self.serviceVersion = version as String
                logger.info("XPCClient: service v\(version as String, privacy: .public)")
                await self.serviceBuildReported(serviceBuild: version as String, appBuild: BuildInfo.gitHash)
            }
        }
    }

    func serviceBuildReported(serviceBuild: String, appBuild: String) async {
        let compatibility = ServiceBuildCompatibility(serviceBuild: serviceBuild, appBuild: appBuild)
        serviceBuildCompatibility = compatibility
        celShadowStreamSession.serviceBuildReported(compatibility)
        if compatibility != .sameBuild {
            celRuleListAvailability = .serviceBuildNotConfirmed
        }
        celRuleStreamSession.serviceBuildReported(compatibility)
        await activeJailedProcessesStore.load(from: ActiveJailedProcessSource(compatibility))
    }

    func requestResync() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: requestResync error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }

        service.requestResync { }
    }

    // MARK: - Policy service writes

    private func sendWrite(
        _ operation: String,
        _ send: (ServiceProtocol, @escaping (Bool) -> Void) -> Void
    ) async throws {
        try await sendRequest(operation, send) { success in
            guard success else {
                logger.error("XPCClient: \(operation, privacy: .public) rejected by service")
                throw PolicyServiceError.rejectedByService
            }
        }
    }

    private func sendRequest<Reply>(
        _ operation: String,
        _ send: (ServiceProtocol, @escaping (Reply) -> Void) -> Void,
        accept: @escaping (Reply) throws -> Void
    ) async throws {
        guard let connection else {
            logger.error("XPCClient: \(operation, privacy: .public) failed: not connected")
            throw PolicyServiceError.notConnected
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resumeOnce = ResumeOnceGuard()
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                logger.error("XPCClient: \(operation, privacy: .public) transport error: \(error.localizedDescription, privacy: .private)")
                resumeOnce.runOnce { continuation.resume(throwing: PolicyServiceError.transportFailure) }
            }
            guard let service = proxy as? ServiceProtocol else {
                logger.error("XPCClient: \(operation, privacy: .public) failed: proxy does not conform to ServiceProtocol")
                resumeOnce.runOnce { continuation.resume(throwing: PolicyServiceError.transportFailure) }
                return
            }
            send(service) { reply in
                resumeOnce.runOnce {
                    do {
                        try accept(reply)
                        continuation.resume()
                    } catch let error as PolicyServiceError {
                        continuation.resume(throwing: error)
                    } catch let error as CELRuleSaveFailure {
                        continuation.resume(throwing: error)
                    } catch {
                        fatalError("XPCClient: a reply check threw an error that is not a PolicyServiceError: \(error)")
                    }
                }
            }
        }
    }

    private func encodeForWrite<Payload: Encodable>(_ payload: Payload, operation: String) throws -> NSData {
        do {
            return try JSONEncoder().encode(payload) as NSData
        } catch let error as EncodingError {
            logger.error("XPCClient: \(operation, privacy: .public) encoding failed: \(String(describing: error), privacy: .private)")
            throw PolicyServiceError.encodingFailed
        }
    }

    // MARK: - Rule writes

    func addRule(_ rule: FAARule) async throws {
        let data = try encodeForWrite(rule, operation: "addRule")
        try await sendWrite("addRule") { $0.addRule(data, withReply: $1) }
    }

    func updateRule(_ rule: FAARule) async throws {
        let data = try encodeForWrite(rule, operation: "updateRule")
        try await sendWrite("updateRule") { $0.updateRule(data, withReply: $1) }
    }

    func removeRule(ruleID: UUID) async throws {
        try await sendWrite("removeRule") { $0.removeRule(ruleID as NSUUID, withReply: $1) }
    }

    // MARK: - Allowlist writes

    func addAllowlistEntry(_ entry: AllowlistEntry) async throws {
        let data = try encodeForWrite(entry, operation: "addAllowlistEntry")
        try await sendWrite("addAllowlistEntry") { $0.addAllowlistEntry(data, withReply: $1) }
    }

    func removeAllowlistEntry(entryID: UUID) async throws {
        try await sendWrite("removeAllowlistEntry") { $0.removeAllowlistEntry(entryID as NSUUID, withReply: $1) }
    }

    // MARK: - Ancestor allowlist writes

    func addAncestorAllowlistEntry(_ entry: AncestorAllowlistEntry) async throws {
        let data = try encodeForWrite(entry, operation: "addAncestorAllowlistEntry")
        try await sendWrite("addAncestorAllowlistEntry") { $0.addAncestorAllowlistEntry(data, withReply: $1) }
    }

    func removeAncestorAllowlistEntry(entryID: UUID) async throws {
        try await sendWrite("removeAncestorAllowlistEntry") { $0.removeAncestorAllowlistEntry(entryID as NSUUID, withReply: $1) }
    }

    // MARK: - Quiet list writes

    func addQuietListEntry(_ entry: QuietListEntry) async throws {
        let data = try encodeForWrite(entry, operation: "addQuietListEntry")
        try await sendWrite("addQuietListEntry") { $0.addQuietListEntry(data, withReply: $1) }
    }

    func removeQuietListEntry(entryID: UUID) async throws {
        try await sendWrite("removeQuietListEntry") { $0.removeQuietListEntry(entryID as NSUUID, withReply: $1) }
    }

    // MARK: - Jail rule writes

    func addJailRule(_ rule: JailRule) async throws {
        let data = try encodeForWrite(rule, operation: "addJailRule")
        try await sendWrite("addJailRule") { $0.addJailRule(data, withReply: $1) }
    }

    func updateJailRule(_ rule: JailRule) async throws {
        let data = try encodeForWrite(rule, operation: "updateJailRule")
        try await sendWrite("updateJailRule") { $0.updateJailRule(data, withReply: $1) }
    }

    func removeJailRule(ruleID: UUID) async throws {
        try await sendWrite("removeJailRule") { $0.removeJailRule(ruleID as NSUUID, withReply: $1) }
    }

    func setMCPEnabled(_ enabled: Bool) async throws {
        try await sendWrite("setMCPEnabled") { $0.setMCPEnabled(enabled, withReply: $1) }
    }

    func setBundleProtectionEnabled(_ enabled: Bool) async throws {
        try await sendWrite("setBundleProtectionEnabled") { $0.setBundleProtectionEnabled(enabled, withReply: $1) }
    }

    func setAdvancedModeEnabled(_ enabled: Bool) async throws {
        try await sendWrite("setAdvancedModeEnabled") { $0.setAdvancedModeEnabled(enabled, withReply: $1) }
    }

    func setCELShadowModeEnabled(_ enabled: Bool) async throws {
        try requireSameServiceBuild("setCELShadowModeEnabled")
        try await sendWrite("setCELShadowModeEnabled") { $0.setCELShadowModeEnabled(enabled, withReply: $1) }
    }

    // MARK: - CEL rule writes

    private func requireSameServiceBuild(_ operation: String) throws {
        guard serviceBuildCompatibility == .sameBuild else {
            logger.error("XPCClient: \(operation, privacy: .public) not sent: the service build is not confirmed as the app build")
            throw PolicyServiceError.serviceBuildNotConfirmed
        }
    }

    func addCELRule(_ definition: CELRuleDefinition) async throws {
        let operation = "addCELRule"
        try requireSameServiceBuild(operation)
        let data = try encodeForWrite(definition, operation: operation)
        try await sendRequest(operation, { $0.addCELRule(data, withReply: $1) }) { outcome in
            try outcome.requireSaved()
        }
    }

    func updateCELRule(_ definition: CELRuleDefinition) async throws {
        let operation = "updateCELRule"
        try requireSameServiceBuild(operation)
        let data = try encodeForWrite(definition, operation: operation)
        try await sendRequest(operation, { $0.updateCELRule(data, withReply: $1) }) { outcome in
            try outcome.requireSaved()
        }
    }

    func removeCELRule(ruleID: UUID) async throws {
        try requireSameServiceBuild("removeCELRule")
        try await sendWrite("removeCELRule") { $0.removeCELRule(ruleID as NSUUID, withReply: $1) }
    }

    func setCELEngineDecides(_ enabled: Bool) async throws {
        try requireSameServiceBuild("setCELEngineDecides")
        try await sendWrite("setCELEngineDecides") { $0.setCELEngineDecides(enabled, withReply: $1) }
    }

    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) async throws {
        let data = try encodeForWrite(signatures, operation: "saveBundleUpdaterSignatures")
        try await sendWrite("saveBundleUpdaterSignatures") { $0.saveBundleUpdaterSignatures(data, withReply: $1) }
    }

    func saveUserDisabledBaselineSigningIDs(_ signingIDs: Set<String>) async throws {
        let data = try encodeForWrite(signingIDs, operation: "saveUserDisabledBaselineSigningIDs")
        try await sendWrite("saveUserDisabledBaselineSigningIDs") { $0.saveUserDisabledBaselineSigningIDs(data, withReply: $1) }
    }

    func setAuditLogSensitiveFields(_ sensitiveFields: AuditLogSensitiveFields) async throws {
        let operation = "setAuditLogSensitiveFields"
        let data = try encodeForWrite(sensitiveFields, operation: operation)
        try await sendRequest(operation, { $0.setAuditLogSensitiveFields(data, withReply: $1) }) { outcomeData in
            try Self.requireApplied(Self.decodedAuditLogPrivacyChangeOutcome(outcomeData), operation: operation)
        }
    }

    private nonisolated static func decodedAuditLogPrivacyChangeOutcome(_ outcomeData: NSData) throws -> AuditLogPrivacyChangeOutcome {
        do {
            return try JSONDecoder().decode(AuditLogPrivacyChangeOutcome.self, from: outcomeData as Data)
        } catch let error as DecodingError {
            logger.error("XPCClient: setAuditLogSensitiveFields reply does not decode: \(String(describing: error), privacy: .private)")
            throw PolicyServiceError.transportFailure
        }
    }

    private nonisolated static func requireApplied(_ outcome: AuditLogPrivacyChangeOutcome, operation: String) throws {
        switch outcome {
        case .applied:
            return
        case .serviceNotConfigured, .malformedRequest:
            logger.error("XPCClient: \(operation, privacy: .public) rejected by service: \(outcome.rawValue, privacy: .public)")
            throw PolicyServiceError.rejectedByService
        }
    }

    func setAuditLogAllowDecisions(_ allowDecisions: AuditLogAllowDecisions) async throws {
        let operation = "setAuditLogAllowDecisions"
        let data = try encodeForWrite(allowDecisions, operation: operation)
        try await sendRequest(operation, { $0.setAuditLogAllowDecisions(data, withReply: $1) }) { outcomeData in
            try Self.requireApplied(Self.decodedAuditLogAllowDecisionsChangeOutcome(outcomeData), operation: operation)
        }
    }

    private nonisolated static func decodedAuditLogAllowDecisionsChangeOutcome(_ outcomeData: NSData) throws -> AuditLogAllowDecisionsChangeOutcome {
        do {
            return try JSONDecoder().decode(AuditLogAllowDecisionsChangeOutcome.self, from: outcomeData as Data)
        } catch let error as DecodingError {
            logger.error("XPCClient: setAuditLogAllowDecisions reply does not decode: \(String(describing: error), privacy: .private)")
            throw PolicyServiceError.transportFailure
        }
    }

    private nonisolated static func requireApplied(_ outcome: AuditLogAllowDecisionsChangeOutcome, operation: String) throws {
        switch outcome {
        case .applied:
            return
        case .serviceNotConfigured, .malformedRequest:
            logger.error("XPCClient: \(operation, privacy: .public) rejected by service: \(outcome.rawValue, privacy: .public)")
            throw PolicyServiceError.rejectedByService
        }
    }

    func setMCPQuietListToolsAccess(_ access: MCPQuietListToolsAccess) async throws {
        let operation = "setMCPQuietListToolsAccess"
        let data = try encodeForWrite(access, operation: operation)
        try await sendRequest(operation, { $0.setMCPQuietListToolsAccess(data, withReply: $1) }) { outcomeData in
            try Self.requireApplied(Self.decodedMCPQuietListToolsChangeOutcome(outcomeData), operation: operation)
        }
    }

    private nonisolated static func decodedMCPQuietListToolsChangeOutcome(_ outcomeData: NSData) throws -> MCPQuietListToolsChangeOutcome {
        do {
            return try JSONDecoder().decode(MCPQuietListToolsChangeOutcome.self, from: outcomeData as Data)
        } catch let error as DecodingError {
            logger.error("XPCClient: setMCPQuietListToolsAccess reply does not decode: \(String(describing: error), privacy: .private)")
            throw PolicyServiceError.transportFailure
        }
    }

    private nonisolated static func requireApplied(_ outcome: MCPQuietListToolsChangeOutcome, operation: String) throws {
        switch outcome {
        case .applied:
            return
        case .serviceNotConfigured, .malformedRequest:
            logger.error("XPCClient: \(operation, privacy: .public) rejected by service: \(outcome.rawValue, privacy: .public)")
            throw PolicyServiceError.rejectedByService
        }
    }

    // MARK: - Process list

    private func sendProcessListRead(
        _ operation: String,
        _ send: (ServiceProtocol, @escaping ([RunningProcessInfo]) -> Void) -> Void
    ) async throws(ServiceReadError) -> [RunningProcessInfo] {
        guard let connection else {
            logger.error("XPCClient: \(operation, privacy: .public) failed: not connected")
            throw .notConnected
        }
        let outcome = await withCheckedContinuation { (continuation: CheckedContinuation<Result<[RunningProcessInfo], ServiceReadError>, Never>) in
            let resumeOnce = ResumeOnceGuard()
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                logger.error("XPCClient: \(operation, privacy: .public) transport error: \(error.localizedDescription, privacy: .private)")
                resumeOnce.runOnce { continuation.resume(returning: .failure(.transportFailure)) }
            }
            guard let service = proxy as? ServiceProtocol else {
                logger.error("XPCClient: \(operation, privacy: .public) failed: proxy does not conform to ServiceProtocol")
                resumeOnce.runOnce { continuation.resume(returning: .failure(.transportFailure)) }
                return
            }
            send(service) { processes in
                resumeOnce.runOnce { continuation.resume(returning: .success(processes)) }
            }
        }
        return try outcome.get()
    }

    func fetchProcessList() async throws(ServiceReadError) -> [RunningProcessInfo] {
        try await sendProcessListRead("fetchProcessList") { $0.fetchProcessList(withReply: $1) }
    }

    func fetchActiveJailedProcesses() async throws(ServiceReadError) -> [RunningProcessInfo] {
        try await sendProcessListRead("fetchActiveJailedProcesses") { $0.fetchActiveJailedProcesses(withReply: $1) }
    }

    private func beginActiveJailedProcessStream() async throws(ServiceReadError) -> [RunningProcessInfo] {
        try await sendProcessListRead("beginActiveJailedProcessStream") { $0.beginActiveJailedProcessStream(withReply: $1) }
    }

    func fetchProcessTree() async throws(ServiceReadError) -> [RunningProcessInfo] {
        try await sendProcessListRead("fetchProcessTree") { $0.fetchProcessTree(withReply: $1) }
    }

    // MARK: - Discovery mode

    func beginDiscovery() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: beginDiscovery error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.beginDiscovery { }
    }

    func endDiscovery() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: endDiscovery error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.endDiscovery { }
    }

    // MARK: - Allow event stream

    func beginAllowEventStream() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: beginAllowEventStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.beginAllowEventStream { success in
            if !success { logger.error("XPCClient: beginAllowEventStream rejected by service") }
        }
    }

    func endAllowEventStream() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: endAllowEventStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.endAllowEventStream { success in
            if !success { logger.error("XPCClient: endAllowEventStream rejected by service") }
        }
    }

    // MARK: - Quiet event stream

    func beginQuietEventStream() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: beginQuietEventStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.beginQuietEventStream { success in
            if !success { logger.error("XPCClient: beginQuietEventStream rejected by service") }
        }
    }

    func endQuietEventStream() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: endQuietEventStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.endQuietEventStream { success in
            if !success { logger.error("XPCClient: endQuietEventStream rejected by service") }
        }
    }

    // MARK: - Metrics event stream

    /// Tracks how many SwiftUI views have asked to be subscribed. Allows duplicate
    /// onAppear/onDisappear pairs without desyncing server-side state.
    private var metricsStreamRefCount = 0

    func beginMetricsEventStream() {
        metricsStreamRefCount += 1
        guard metricsStreamRefCount == 1 else { return }
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: beginMetricsEventStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.beginMetricsEventStream { success in
            if !success { logger.error("XPCClient: beginMetricsEventStream rejected by service") }
        }
    }

    func endMetricsEventStream() {
        guard metricsStreamRefCount > 0 else { return }
        metricsStreamRefCount -= 1
        guard metricsStreamRefCount == 0 else { return }
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: endMetricsEventStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.endMetricsEventStream { success in
            if !success { logger.error("XPCClient: endMetricsEventStream rejected by service") }
        }
    }

    // MARK: - CEL shadow stream

    func beginCELShadowStream() {
        celShadowStreamSession.begin()
    }

    func endCELShadowStream() {
        celShadowStreamSession.end()
    }

    private func sendBeginCELShadowStream() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ [weak self] error in
            logger.error("XPCClient: beginCELShadowStream error: \(error.localizedDescription, privacy: .public)")
            Task { @MainActor in
                self?.celShadowMismatchAccumulator.abandonBegin()
            }
        }) as? ServiceProtocol else { return }
        let generation = celShadowMismatchAccumulator.beginRequested()
        service.beginCELShadowStream { [weak self] state in
            Task { @MainActor in
                guard let self else { return }
                let outcome = self.celShadowMismatchAccumulator.receiveReply(state.mismatches, generation: generation)
                guard outcome == .applied else { return }
                self.celShadowMismatches = self.celShadowMismatchAccumulator.mismatches
                self.celShadowCompileFailures = state.compileFailures
            }
        }
    }

    private func sendEndCELShadowStream() {
        celShadowMismatchAccumulator.abandonBegin()
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: endCELShadowStream error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.endCELShadowStream { success in
            if !success { logger.error("XPCClient: endCELShadowStream rejected by service") }
        }
    }

    // MARK: - CEL rule stream

    private func sendBeginCELRuleStream() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ [weak self] error in
            logger.error("XPCClient: beginCELRuleStream error: \(error.localizedDescription, privacy: .public)")
            Task { @MainActor in
                self?.celRuleStreamSession.beginFailed()
            }
        }) as? ServiceProtocol else {
            logger.error("XPCClient: beginCELRuleStream not sent: not connected")
            celRuleStreamSession.beginFailed()
            return
        }
        let generation = celRuleListStateGate.beginRequested()
        service.beginCELRuleStream { [weak self] state in
            Task { @MainActor in
                guard let self else { return }
                guard self.celRuleListStateGate.receiveReply(generation: generation) == .apply else { return }
                self.applyCELRuleListState(state)
            }
        }
    }

    private func applyCELRuleListState(_ state: CELRuleListState) {
        let userRules: [CELRuleDefinition]
        let managedRules: [CELRuleDefinition]
        let compileFailures: [CELRuleCompileFailure]
        do {
            userRules = try state.decodedUserRules()
            managedRules = try state.decodedManagedRules()
            compileFailures = try state.decodedCompileFailures()
        } catch let error as DecodingError {
            logger.fault("XPCClient: Failed to decode the CEL rule list — \(String(describing: error), privacy: .public) — version mismatch, invalidating connection")
            handleServiceVersionMismatch()
            return
        } catch {
            preconditionFailure("JSONDecoder.decode threw a non-DecodingError: \(error)")
        }
        userCELRules = userRules
        managedCELRules = managedRules
        celRuleCompileFailures = compileFailures
        celEngineDecides = state.celEngineDecides
        celEngineManagement = state.celEngineManagement
        usesDeprecatedFAAPolicyKey = state.usesDeprecatedFAAPolicyKey
        celRuleListAvailability = CELRuleListAvailability(readiness: state.readiness)
    }

    // MARK: - Signature issue resolution

    /// Polls opfilter for any current signature-issue notification and surfaces
    /// it via `pendingSignatureIssue`. Called after every successful
    /// `registerClient` so the suspect dialog appears reliably across opfilter
    /// restarts, including while the GUI is already running and reconnects.
    private func fetchPendingSignatureIssueAfterConnect() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: fetchPendingSignatureIssue error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.fetchPendingSignatureIssue { [weak self] notification in
            guard let notification else { return }
            self?.signatureIssueDetected(notification)
        }
    }

    func approveSignatureIssue() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: approveSignatureIssue error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.approveSignatureIssue { [weak self] in
            Task { @MainActor in
                self?.pendingSignatureIssue = nil
            }
        }
    }

    func rejectSignatureIssue() {
        guard let service = connection?.remoteObjectProxyWithErrorHandler({ error in
            logger.error("XPCClient: rejectSignatureIssue error: \(error.localizedDescription, privacy: .public)")
        }) as? ServiceProtocol else { return }
        service.rejectSignatureIssue { [weak self] in
            Task { @MainActor in
                self?.pendingSignatureIssue = nil
            }
        }
    }

    // MARK: - Events

    private func sendDenyNotificationIfNeeded(for event: FolderOpenEvent) {
        guard case .post = denyNotificationThrottle.evaluate(event, at: Date()) else { return }

        let content = UNMutableNotificationContent()
        content.title = "Access Denied"
        content.body = "\(event.processPath.split(separator: "/").last.map(String.init) ?? event.processPath) was blocked from accessing \(event.path)"
        content.sound = .default

        content.userInfo = ["eventID": event.eventID.uuidString]
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error { logger.error("XPCClient: notification error: \(error.localizedDescription, privacy: .public)") }
        }
    }

    func clearEvents() {
        pendingEvents.removeAll(keepingCapacity: true)
        events.removeAll()
    }

    func fetchHistoricEvents() {
        guard let conn = connection,
              let service = conn.remoteObjectProxyWithErrorHandler({ error in
                  logger.error("XPCClient: fetchHistoricEvents error: \(error.localizedDescription, privacy: .public)")
              }) as? ServiceProtocol else {
            return
        }
        service.fetchRecentEvents { [weak self] historicEvents in
            Task { @MainActor in
                guard let self = self else { return }
                let existingIDs = Set((self.events + self.pendingEvents).map(\.eventID))
                let newEvents = historicEvents.filter { !existingIDs.contains($0.eventID) }
                self.events = RetainedHistory.keepingNewest(
                    (self.events + newEvents).sorted { $0.timestamp > $1.timestamp },
                    ordered: .newestFirst,
                    limit: RetainedHistory.maximumFolderOpenEvents
                )
            }
        }
    }

    func fetchHistoricTamperEvents() {
        guard let conn = connection,
              let service = conn.remoteObjectProxyWithErrorHandler({ error in
                  logger.error("XPCClient: fetchHistoricTamperEvents error: \(error.localizedDescription, privacy: .public)")
              }) as? ServiceProtocol else {
            return
        }
        service.fetchRecentTamperEvents { [weak self] historicEvents in
            Task { @MainActor in
                guard let self = self else { return }
                let existingIDs = Set((self.tamperEvents + self.pendingTamperEvents).map(\.eventID))
                let newEvents = historicEvents.filter { !existingIDs.contains($0.eventID) }
                self.tamperEvents = RetainedHistory.keepingNewest(
                    (self.tamperEvents + newEvents).sorted { $0.timestamp > $1.timestamp },
                    ordered: .newestFirst,
                    limit: RetainedHistory.maximumTamperEvents
                )
            }
        }
    }
}

// MARK: - Store service protocols

extension XPCClient: RuleServiceProtocol {}
extension XPCClient: CELRuleServiceProtocol {}
extension XPCClient: AllowlistServiceProtocol {}
extension XPCClient: QuietListServiceProtocol {}
extension XPCClient: JailServiceProtocol {}
extension XPCClient: BundleUpdaterServiceProtocol {}
extension XPCClient: AuditLogPrivacyServiceProtocol {}
extension XPCClient: AuditLogAllowDecisionsServiceProtocol {}
extension XPCClient: MCPQuietListToolsServiceProtocol {}

// MARK: - ClientProtocol

extension XPCClient {
    /// Decodes a payload that opfilter pushed, then applies it on the main actor.
    /// A payload that does not decode means opfilter runs a different version,
    /// so the connection stops and the app shows the version mismatch banner.
    nonisolated private func decodePush<Payload: Decodable>(
        _ type: Payload.Type,
        from data: NSData,
        describedAs payloadName: String,
        apply: @escaping @MainActor (Payload) -> Void
    ) {
        let bytes = data as Data
        Task { @MainActor in
            self.decodeOnMainActor(from: bytes, describedAs: payloadName, apply: apply)
        }
    }

    private func decodeOnMainActor<Payload: Decodable>(
        from bytes: Data,
        describedAs payloadName: String,
        apply: (Payload) -> Void
    ) {
        let payload: Payload
        do {
            payload = try JSONDecoder().decode(Payload.self, from: bytes)
        } catch let error as DecodingError {
            logger.fault("XPCClient: Failed to decode \(payloadName, privacy: .public) — \(String(describing: error), privacy: .public) — version mismatch, invalidating connection")
            handleServiceVersionMismatch()
            return
        } catch {
            preconditionFailure("JSONDecoder.decode threw a non-DecodingError: \(error)")
        }
        apply(payload)
    }
}

extension XPCClient: ClientProtocol {
    nonisolated func folderOpened(_ event: FolderOpenEvent) {
        logger.debug("XPCClient: Received folder open event: \(event.path, privacy: .private(mask: .hash))")
        Task { @MainActor in
            self.pendingEvents.append(event)
            if !event.accessAllowed {
                self.sendDenyNotificationIfNeeded(for: event)
            }
        }
    }

    nonisolated func managedRulesUpdated(_ rulesData: NSData) {
        decodePush([FAARule].self, from: rulesData, describedAs: "managed rules") { rules in
            self.requirePushReceivers().policyStore.receivedManagedRules(rules)
        }
    }

    nonisolated func userRulesUpdated(_ rulesData: NSData) {
        decodePush([FAARule].self, from: rulesData, describedAs: "user rules") { rules in
            self.requirePushReceivers().policyStore.receivedUserRules(rules)
        }
    }

    nonisolated func managedAllowlistUpdated(_ allowlistData: NSData) {
        decodePush([AllowlistEntry].self, from: allowlistData, describedAs: "managed allowlist") { entries in
            self.requirePushReceivers().allowlistStore.receivedManagedEntries(entries)
        }
    }

    nonisolated func signatureIssueDetected(_ issue: SignatureIssueNotification) {
        let pendingIssue: PendingSignatureIssue
        do {
            pendingIssue = try PendingSignatureIssue(decoding: issue)
        } catch {
            logger.fault("XPCClient: Failed to decode suspect signature issue data — \(String(describing: error), privacy: .public) — version mismatch, invalidating connection")
            Task { @MainActor in self.handleServiceVersionMismatch() }
            return
        }

        logger.warning("XPCClient: Signature issue received — \(pendingIssue.suspectRules.count) suspect rule(s), \(pendingIssue.suspectAllowlist.count) suspect allowlist entry/entries, \(pendingIssue.suspectJailRules.count) suspect jail rule(s)")
        Task { @MainActor in
            self.pendingSignatureIssue = pendingIssue
        }
    }

    nonisolated func userAllowlistUpdated(_ allowlistData: NSData) {
        decodePush([AllowlistEntry].self, from: allowlistData, describedAs: "user allowlist") { entries in
            self.requirePushReceivers().allowlistStore.receivedUserEntries(entries)
        }
    }

    nonisolated func managedAncestorAllowlistUpdated(_ allowlistData: NSData) {
        decodePush([AncestorAllowlistEntry].self, from: allowlistData, describedAs: "managed ancestor allowlist") { entries in
            self.requirePushReceivers().allowlistStore.receivedManagedAncestorEntries(entries)
        }
    }

    nonisolated func userAncestorAllowlistUpdated(_ allowlistData: NSData) {
        decodePush([AncestorAllowlistEntry].self, from: allowlistData, describedAs: "user ancestor allowlist") { entries in
            self.requirePushReceivers().allowlistStore.receivedUserAncestorEntries(entries)
        }
    }

    nonisolated func managedQuietListUpdated(_ quietListData: NSData) {
        decodePush([QuietListEntry].self, from: quietListData, describedAs: "managed quiet list") { entries in
            self.requirePushReceivers().quietListStore.receivedManagedEntries(entries)
        }
    }

    nonisolated func quietListUpdated(_ quietListData: NSData) {
        decodePush([QuietListEntry].self, from: quietListData, describedAs: "user quiet list") { entries in
            self.requirePushReceivers().quietListStore.receivedUserEntries(entries)
        }
    }

    nonisolated func managedJailRulesUpdated(_ rulesData: NSData) {
        decodePush([JailRule].self, from: rulesData, describedAs: "managed jail rules") { rules in
            self.requirePushReceivers().jailStore.receivedManagedRules(rules)
        }
    }

    nonisolated func userJailRulesUpdated(_ rulesData: NSData) {
        decodePush([JailRule].self, from: rulesData, describedAs: "user jail rules") { rules in
            self.requirePushReceivers().jailStore.receivedUserRules(rules)
        }
    }

    // The selector stays so an opfilter of an earlier version can still send
    // it (AR-16). Jail enforcement follows the jail rules, so the app has no
    // jail switch state to show.
    nonisolated func jailEnabledUpdated(_ enabled: Bool) {}

    nonisolated func mcpEnabledUpdated(_ enabled: Bool) {
        Task { @MainActor in
            self.mcpEnabled = enabled
        }
    }

    nonisolated func bundleProtectionEnabledUpdated(_ enabled: Bool) {
        Task { @MainActor in
            self.bundleProtectionEnabled = enabled
        }
    }

    nonisolated func celShadowModeEnabledUpdated(_ enabled: Bool) {
        Task { @MainActor in
            self.celShadowModeEnabled = enabled
        }
    }

    nonisolated func advancedModeEnabledUpdated(_ enabled: Bool) {
        Task { @MainActor in
            self.advancedModeEnabled = enabled
        }
    }

    nonisolated func metricsUpdated(_ snapshot: PipelineMetricsSnapshot) {
        Task { @MainActor in
            metricsHistory = RetainedHistory.keepingNewest(
                metricsHistory + [snapshot],
                ordered: .oldestFirst,
                limit: RetainedHistory.maximumMetricsSnapshots
            )
        }
    }

    nonisolated func celShadowMismatchRecorded(_ mismatch: CELShadowMismatch) {
        Task { @MainActor in
            celShadowMismatchAccumulator.receivePush(mismatch)
        }
    }

    nonisolated func celShadowCompileFailuresUpdated(_ failures: [CELShadowCompileFailure]) {
        Task { @MainActor in
            celShadowCompileFailures = failures
        }
    }

    nonisolated func celRulesUpdated(_ state: CELRuleListState) {
        Task { @MainActor in
            guard celRuleListStateGate.receivePush() == .apply else { return }
            applyCELRuleListState(state)
        }
    }

    nonisolated func tamperAttemptDenied(_ event: TamperAttemptEvent) {
        logger.warning("XPCClient: Tamper attempt denied — PID \(event.sourcePID, privacy: .public) signingID: \(event.signingID, privacy: .private)")
        Task { @MainActor in
            self.pendingTamperEvents.append(event)
        }
    }

    nonisolated func activeJailedProcessesUpdated(_ processes: [RunningProcessInfo]) {
        Task { @MainActor in
            self.activeJailedProcessesStore.receivedPush(processes)
        }
    }

    nonisolated func serviceReady(_ isReady: Bool) {
        Task { @MainActor in
            self.isServiceReady = isReady
        }
    }

    nonisolated func bundleUpdaterSignaturesUpdated(_ signaturesData: NSData) {
        decodePush([BundleUpdaterSignature].self, from: signaturesData, describedAs: "bundle updater signatures") { signatures in
            self.requirePushReceivers().bundleUpdaterStore.receivedSignatures(signatures)
        }
    }

    nonisolated func disabledBaselineAllowlistUpdated(_ disabledData: NSData) {
        decodePush(DisabledBaselineAllowlist.self, from: disabledData, describedAs: "disabled baseline allowlist") { disabled in
            self.requirePushReceivers().allowlistStore.receivedDisabledBaselineAllowlist(disabled)
        }
    }

    nonisolated func auditLogPrivacyUpdated(_ settingData: NSData) {
        let setting: AuditLogPrivacySetting
        do {
            setting = try JSONDecoder().decode(AuditLogPrivacySetting.self, from: settingData as Data)
        } catch let error as DecodingError {
            logger.fault("XPCClient: Failed to decode audit log privacy setting — version mismatch, invalidating connection: \(String(describing: error), privacy: .private)")
            Task { @MainActor in self.handleServiceVersionMismatch() }
            return
        } catch {
            fatalError("XPCClient: JSONDecoder threw an error that is not a DecodingError: \(error)")
        }
        Task { @MainActor in
            self.requirePushReceivers().auditLogPrivacyStore.receivedSetting(setting)
        }
    }

    nonisolated func auditLogAllowDecisionsUpdated(_ settingData: NSData) {
        decodePush(AuditLogAllowDecisionsSetting.self, from: settingData, describedAs: "audit log allow decisions setting") { setting in
            self.requirePushReceivers().auditLogAllowDecisionsStore.receivedSetting(setting)
        }
    }

    nonisolated func mcpQuietListToolsAccessUpdated(_ accessData: NSData) {
        decodePush(MCPQuietListToolsAccess.self, from: accessData, describedAs: "MCP quiet list tools access") { access in
            self.requirePushReceivers().mcpQuietListToolsStore.receivedAccess(access)
        }
    }

    func requestAuthorization(
        processName: String,
        signingID: String,
        teamID: String,
        pid: Int,
        pidVersion: UInt32,
        path: String,
        isWrite: Bool,
        remainingSeconds: Double,
        ancestors: [AncestorInfo],
        protectedPaths: [String],
        withReply reply: @escaping (Bool) -> Void
    ) {
        Task { @MainActor in
            let request = AuthorizationRequestWindow.AuthRequest(
                processName: processName,
                signingID: signingID,
                teamID: teamID,
                path: path,
                isWrite: isWrite,
                remainingSeconds: remainingSeconds,
                ancestors: ancestors,
                protectedPaths: protectedPaths,
                reply: reply
            )
            self.requirePushReceivers().authorizationRequestWindow.enqueue(request)
        }
    }
}
