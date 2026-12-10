//
//  main.swift
//  opfilter
//
//  Created by Craig J. Bass on 26/01/2026.
//

import Foundation
import OSLog
import os

let evictionQueue      = DispatchQueue(label: "uk.craigbass.clearancekit.process-tree-eviction", qos: .background)
let esAdapterQueue     = DispatchQueue(label: "uk.craigbass.clearancekit.es-adapter",            qos: .userInteractive)
let esJailAdapterQueue = DispatchQueue(label: "uk.craigbass.clearancekit.es-jail-adapter",       qos: .userInteractive)
let hotPathQueue       = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.hot",          qos: .userInteractive)
let slowWorkerQueue    = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.slow",         qos: .userInitiated,    attributes: .concurrent)
let slowDispatchQueue  = DispatchQueue(label: "uk.craigbass.clearancekit.pipeline.slow-dispatch", qos: .userInitiated)
let processTreeQueue   = DispatchQueue(label: "uk.craigbass.clearancekit.process-tree",          qos: .userInitiated)
let postRespondQueue   = DispatchQueue(label: "uk.craigbass.clearancekit.post-respond",          qos: .background)
let xpcServerQueue     = DispatchQueue(label: "uk.craigbass.clearancekit.xpc-server",            qos: .userInitiated)
let metricsQueue       = DispatchQueue(label: "uk.craigbass.clearancekit.metrics",               qos: .utility)
let jailSweepQueue     = DispatchQueue(label: "uk.craigbass.clearancekit.jail-sweep",            qos: .background)
let jailCascadeQueue   = DispatchQueue(label: "uk.craigbass.clearancekit.jail-cascade",          qos: .background,       attributes: .concurrent)
// Listing a wildcard directory makes opfilter itself generate AUTH_READDIR
// events, which esAdapterQueue answers. The listing runs on its own queue so
// it never blocks esAdapterQueue or the caller of updatePolicy.
let muteExpansionQueue = DispatchQueue(label: "uk.craigbass.clearancekit.mute-expansion",        qos: .userInitiated)

let slowWorkerSemaphore = DispatchSemaphore(value: 2)
let eventSignal = DispatchSemaphore(value: 0)
let slowSignal = DispatchSemaphore(value: 0)

let dataDirectory = URL(fileURLWithPath: "/Library/Application Support/clearancekit")

// Start the XPC server before the slow process-tree scan so the GUI can connect
// immediately and show a loading state while opfilter finishes initialising.
let broadcaster = EventBroadcaster()
let metricsLogger = Logger(subsystem: "uk.craigbass.clearancekit.metrics", category: "metrics")
let compositionLogger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "composition")

// The metrics timer is constructed before the server so we can hand its
// controller to the metrics broadcaster, but its sample handler captures
// `server`, so we wire `server` into the closure via a holder.
final class MetricsServerHolder: @unchecked Sendable {
    var server: XPCServer?
}
let serverHolder = MetricsServerHolder()

// The XPC listener starts before the pipeline and the jail interactor exist,
// so a GUI client can start the metrics timer while start-up runs. A top-level
// global in main.swift must not be read before its line runs, so the timer
// reads the metric sources from this lock and skips a sample until they are set.
struct MetricsSources: Sendable {
    let pipeline: FileAuthPipeline
    let jailInteractor: JailFilterInteractor
    let celShadowEvaluator: CELShadowEvaluator
}
let metricsSources = OSAllocatedUnfairLock<MetricsSources?>(initialState: nil)

let metricsTimer = DispatchSourceMetricsTimer(queue: metricsQueue) {
    let sampleDate = Date(timeIntervalSince1970: Double(clock_gettime_nsec_np(CLOCK_REALTIME)) / 1_000_000_000)
    guard let sources = metricsSources.withLock({ $0 }) else {
        metricsLogger.info("pipeline_metrics sample skipped — start-up has not set the pipeline and the jail interactor yet")
        return
    }
    let m = sources.pipeline.metrics()
    let jm = sources.jailInteractor.jailMetrics()
    let shadowMetrics = sources.celShadowEvaluator.shadowMetrics()
    if let server = serverHolder.server {
        server.pushMetrics(m, jail: jm, shadow: shadowMetrics, timestamp: sampleDate)
    } else {
        metricsLogger.error("pipeline_metrics sample not sent — the XPC server is not set in the holder yet")
    }
    metricsLogger.info("""
    pipeline_metrics \
    ts=\(sampleDate.timeIntervalSince1970, privacy: .public) \
    eventBufferEnqueueCount=\(m.eventBufferEnqueueCount, privacy: .public) \
    eventBufferDropCount=\(m.eventBufferDropCount, privacy: .public) \
    hotPathProcessedCount=\(m.hotPathProcessedCount, privacy: .public) \
    hotPathRespondedCount=\(m.hotPathRespondedCount, privacy: .public) \
    slowQueueEnqueueCount=\(m.slowQueueEnqueueCount, privacy: .public) \
    slowQueueDropCount=\(m.slowQueueDropCount, privacy: .public) \
    slowPathProcessedCount=\(m.slowPathProcessedCount, privacy: .public) \
    jailEvaluatedCount=\(jm.jailEvaluatedCount, privacy: .public) \
    jailDenyCount=\(jm.jailDenyCount, privacy: .public)
    """)
}
let metricsBroadcaster = MetricsBroadcaster(timerController: metricsTimer)

// The shadow evaluator is built after the server, and a GUI client can begin the
// shadow stream while start-up runs. The stream reads the compile failures through
// this lock and sees none until the evaluator is set.
let celShadowEvaluatorReference = OSAllocatedUnfairLock<CELShadowEvaluator?>(initialState: nil)
let celShadowMismatchBuffer = CELShadowMismatchBuffer()
let celShadowBroadcaster = CELShadowMismatchBroadcaster(
    mismatchSnapshot: { celShadowMismatchBuffer.snapshot() },
    compileFailureSnapshot: { celShadowEvaluatorReference.withLock { $0 }?.compileFailures() ?? [] }
)

// The repository and the deciding policy are built after the server, and a GUI
// client can begin the CEL rule stream while start-up runs. The stream reads the
// repository through this lock and the deciding policy through the server;
// configure(_:initialDecidingPolicy:) broadcasts the stored state once both are set.
let policyRepositoryReference = OSAllocatedUnfairLock<PolicyRepository?>(initialState: nil)
let celRuleBroadcaster = CELRuleBroadcaster(stateSnapshot: {
    guard let repository = policyRepositoryReference.withLock({ $0 }),
          let decidingPolicy = serverHolder.server?.currentDecidingPolicy() else {
        return CELRuleListState.notConfigured
    }
    return CELRuleListState.current(from: repository, enforcing: decidingPolicy)
})

let server = XPCServer(
    broadcaster: broadcaster,
    metricsBroadcaster: metricsBroadcaster,
    celShadowBroadcaster: celShadowBroadcaster,
    celRuleBroadcaster: celRuleBroadcaster,
    serverQueue: xpcServerQueue
)
serverHolder.server = server
server.start()

let processTree = ProcessTree(evictionQueue: evictionQueue)
processTree.replaceAllRecords(with: ProcessTableScanner.scanRunningProcesses())

let policySigner = PolicySigner()
let database = Database(
    directory: dataDirectory,
    signatureService: TableSignatureService(signingKey: policySigner, ratchetStore: SystemKeychainEpochRatchetStore()),
    keyMigration: policySigner
)
let managedFAARules = ManagedPolicyLoader.load().resolved(keeping: [])
let managedCELRules = ManagedCELRuleLoader.load().resolved(keeping: [])
let managedAllowlist = ManagedAllowlistLoader.load().resolved(keeping: [])
let managedQuietList = ManagedQuietListLoader.load().resolved(keeping: [])
let managedJailRules = ManagedJailRuleLoader.load().resolved(keeping: [])
let xprotectEntries = enumerateXProtectEntries()
let managedDisabledBaselineSigningIDs = ManagedDisabledBaselineAllowlistLoader.load().resolved(keeping: [])
let managedAuditLogSensitiveFieldsLoader = ManagedAuditLogSensitiveFieldsLoader(preferencesDomain: XPCConstants.managedPreferencesDomain)
let managedAuditLogSensitiveFields = managedAuditLogSensitiveFieldsLoader.load().profileSensitiveFields
let managedAuditLogAllowDecisionsLoader = ManagedAuditLogAllowDecisionsLoader(preferencesDomain: XPCConstants.managedPreferencesDomain)
let managedAuditLogAllowDecisions = managedAuditLogAllowDecisionsLoader.load().profileAllowDecisions
let managedCELEngineManagement = ManagedCELEngineDecidesLoader.load().profileManagement
let policyRepository = PolicyRepository(
    database: database,
    managedFAARules: managedFAARules,
    managedCELRules: managedCELRules,
    managedAllowlist: managedAllowlist,
    managedQuietList: managedQuietList,
    managedJailRules: managedJailRules,
    xprotectEntries: xprotectEntries,
    managedDisabledBaselineSigningIDs: managedDisabledBaselineSigningIDs,
    managedAuditLogSensitiveFields: managedAuditLogSensitiveFields,
    managedAuditLogAllowDecisions: managedAuditLogAllowDecisions,
    managedCELEngineManagement: managedCELEngineManagement
)
policyRepositoryReference.withLock { $0 = policyRepository }

// The stored user rules move to the CEL rule table before the first policy
// build, so the first policy already enforces them as CEL rules (#207).
switch policyRepository.migrateUserRulesToCEL() {
case .nothingToMigrate:
    compositionLogger.notice("User rule migration: no user_rules row to move to user_cel_rules")
case .migrated(let count):
    compositionLogger.notice("User rule migration: moved \(count, privacy: .public) user_rules row(s) to user_cel_rules")
case .waitingForSignatureResolution:
    compositionLogger.warning("User rule migration: waiting — a user rule table is suspect, so the rows move when the signature issue is resolved")
case .failed:
    compositionLogger.error("User rule migration: failed — the database rolled back the write, so the user rules stay in user_rules and the next start tries again")
}

let postRespondHandler: PostRespondHandler = PostRespondHandler(
    quietListProvider: { policyRepository.mergedQuietList() },
    auditLogger: AuditLogger(accountNames: .system),
    auditLogSensitiveFieldsProvider: { policyRepository.auditLogPrivacySetting().effectiveSensitiveFields },
    auditLogAllowDecisionsProvider: { policyRepository.auditLogAllowDecisionsSetting().effectiveAllowDecisions },
    ttyNotifier: TTYNotifier(),
    currentTime: Date.init,
    onEvent: { event in server.handleEvent(event) },
    postRespondQueue: postRespondQueue
)
let allowlistState = AllowlistState()
let authorizationGate = AuthorizationGate(now: Date.init)

let bundleCodesignCache = BundleCodesignCache(
    currentTime: Date.init,
    executableEnumerator: BundleCodesignCache.enumerateExecutables(in:),
    signatureReader: BundleCodesignCache.readTeamID(at:)
)
let bundleProtectionEvaluator = BundleProtectionEvaluator(
    cache: bundleCodesignCache,
    updaterSignaturesProvider: { policyRepository.bundleUpdaterSignatures() },
    enabledProvider: { policyRepository.bundleProtectionEnabled }
)

func reportCELShadowMismatch(_ mismatch: CELShadowMismatch) {
    celShadowBroadcaster.broadcast(mismatch)
}

func reportCELShadowCompileFailures(_ failures: [CELShadowCompileFailure]) {
    celShadowBroadcaster.broadcast(compileFailures: failures)
}

let celShadowEvaluator = CELShadowEvaluator(
    processTree: processTree,
    enabledProvider: { policyRepository.celShadowModeEnabled },
    buffer: celShadowMismatchBuffer,
    onMismatch: { reportCELShadowMismatch($0) },
    onCompileFailures: { reportCELShadowCompileFailures($0) }
)
celShadowEvaluatorReference.withLock { $0 = celShadowEvaluator }

// The interactor and the ES mute set start from this one policy, so the first
// event is decided by the same rules that selected it.
let initialDecidingPolicy = CELDecidingPolicy(policyRepository.policySources())
let initialPolicy = EnforcedPolicy.make(
    initialDecidingPolicy,
    legacyRules: policyRepository.legacyEngineRules(),
    setting: CELEngineSetting(celEngineDecides: policyRepository.celEngineDecides)
)

let faaInteractorRef = WeakBox<FAAFilterInteractor>()
let policyGeneration = PolicyGeneration()
let pipeline: FileAuthPipeline = FileAuthPipeline(
    processTree: processTree,
    policyProvider: {
        guard let interactor = faaInteractorRef.value else {
            compositionLogger.fault("FileAuthPipeline asked for the policy before the FAAFilterInteractor was set; the event is evaluated with no rules")
            return .currentEngine([])
        }
        return interactor.currentPolicy()
    },
    allowlistProvider: { allowlistState.currentAllowlist() },
    ancestorAllowlistProvider: { allowlistState.currentAncestorAllowlist() },
    postRespond: { event, decision, ancestors, dwell in
        postRespondHandler.postRespond(fileEvent: event, decision: decision, ancestors: ancestors, dwellNanoseconds: dwell)
        bundleCodesignCache.invalidateIfInCodeSignatureFolder(event.path)
    },
    authorizationGate: authorizationGate,
    authorizationHandler: { event, sessions, subject in
        authorizationGate.requestAuthorization(
            event: event,
            sessions: sessions,
            subject: subject,
            broadcaster: broadcaster,
            postRespond: { evt, decision, ancestors, dwell in
                postRespondHandler.postRespond(fileEvent: evt, decision: decision, ancestors: ancestors, dwellNanoseconds: dwell)
            }
        )
    },
    hotPathQueue: hotPathQueue,
    slowWorkerQueue: slowWorkerQueue,
    slowDispatchQueue: slowDispatchQueue,
    slowWorkerSemaphore: slowWorkerSemaphore,
    eventSignal: eventSignal,
    slowSignal: slowSignal,
    shadowEnabled: { policyRepository.celShadowModeEnabled },
    shadowSubmit: { celShadowEvaluator.submit($0) },
    bundleProtectionEvaluator: bundleProtectionEvaluator,
    auditLogAllowDecisionsProvider: { policyRepository.auditLogAllowDecisionsSetting().effectiveAllowDecisions },
    policyGeneration: policyGeneration
)
let faaInteractor = FAAFilterInteractor(
    initialPolicy: initialPolicy,
    allowlistState: allowlistState,
    processTree: processTree,
    pipeline: pipeline,
    processTreeQueue: processTreeQueue,
    postRespondHandler: postRespondHandler,
    policyGeneration: policyGeneration
)
faaInteractorRef.value = faaInteractor
pipeline.start()

let jailInteractor = JailFilterInteractor(
    allowlistState: allowlistState,
    processTree: processTree,
    postRespondHandler: postRespondHandler
)
metricsSources.withLock { $0 = MetricsSources(pipeline: pipeline, jailInteractor: jailInteractor, celShadowEvaluator: celShadowEvaluator) }

let tamperResistanceAdapter = ESTamperResistanceAdapter(
    esAPI: LiveEndpointSecurityAPI(),
    onTamperDenied: { event in server.handleTamperEvent(event) }
)

let deferredMuteExpansionRefreshDelay: DispatchTimeInterval = .seconds(5)
let pathMuteController = PathMuteController(
    esAPI: LiveEndpointSecurityAPI(),
    permanentSelection: PermanentMuteScope.selection,
    permanentPatterns: PermanentMuteScope.patterns,
    listDirectory: listDirectoryEntries,
    scheduleRefresh: { muteExpansionQueue.async(execute: $0) },
    scheduleDeferredRefresh: { muteExpansionQueue.asyncAfter(deadline: .now() + deferredMuteExpansionRefreshDelay, execute: $0) },
    currentTime: mach_absolute_time
)
let adapter = ESInboundAdapter(interactor: faaInteractor, pathMuteController: pathMuteController, policyGeneration: policyGeneration, esAdapterQueue: esAdapterQueue)
let activeJailedProcessPushInterval: DispatchTimeInterval = .milliseconds(500)
let activeJailedProcessChangeNotifier = CoalescingChangeNotifier(
    interval: activeJailedProcessPushInterval,
    schedule: { delay, work in xpcServerQueue.asyncAfter(deadline: .now() + delay, execute: work) },
    deliver: { server.pushActiveJailedProcesses() }
)
let jailAdapter = ESJailAdapter(
    interactor: jailInteractor,
    processTree: processTree,
    onJailedProcessSetChanged: { activeJailedProcessChangeNotifier.noteChange() },
    esJailAdapterQueue: esJailAdapterQueue,
    jailSweepQueue: jailSweepQueue,
    jailCascadeQueue: jailCascadeQueue
)

server.configure(XPCServer.ServerContext(
    processTree: processTree,
    policyRepository: policyRepository,
    faaInteractor: faaInteractor,
    jailInteractor: jailInteractor,
    celShadowEvaluator: celShadowEvaluator,
    adapter: adapter,
    jailAdapter: jailAdapter,
    managedAuditLogSensitiveFieldsLoader: managedAuditLogSensitiveFieldsLoader,
    managedAuditLogAllowDecisionsLoader: managedAuditLogAllowDecisionsLoader
), initialDecidingPolicy: initialDecidingPolicy)

tamperResistanceAdapter.start()

jailAdapter.start()
jailAdapter.startSweepTimer()
adapter.start(initialPolicy: initialPolicy, onXProtectChanged: { server.handleXProtectChange() })
xpcServerQueue.sync { server.applyPolicyToFilter() }
server.applyAllowlistToFilter()
server.applyJailRulesToFilter()

compositionLogger.notice("""
opfilter started \
build=\(BuildInfo.gitHash, privacy: .public) \
managedRules=\(managedFAARules.isEmpty ? "absent" : "present", privacy: .public) \
managedAllowlist=\(managedAllowlist.isEmpty ? "absent" : "present", privacy: .public) \
managedQuietList=\(managedQuietList.isEmpty ? "absent" : "present", privacy: .public) \
managedJailRules=\(managedJailRules.isEmpty ? "absent" : "present", privacy: .public) \
managedDisabledBaselineSigningIDs=\(managedDisabledBaselineSigningIDs.isEmpty ? "absent" : "present", privacy: .public) \
jail=\(policyRepository.mergedJailRules().isEmpty ? "off" : "on", privacy: .public) \
mcp=\(policyRepository.mcpEnabled ? "on" : "off", privacy: .public) \
bundleProtection=\(policyRepository.bundleProtectionEnabled ? "on" : "off", privacy: .public) \
advancedMode=\(policyRepository.advancedModeEnabled ? "on" : "off", privacy: .public) \
auditLogAllowDecisions=\(policyRepository.auditLogAllowDecisionsSetting().effectiveAllowDecisions.rawValue, privacy: .public) \
mcpQuietListTools=\(policyRepository.mcpQuietListToolsAccess.rawValue, privacy: .public)
""")

dispatchMain()
