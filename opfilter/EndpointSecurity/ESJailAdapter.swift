//
//  ESJailAdapter.swift
//  opfilter
//
//  A dedicated ES client for App Jail enforcement. Jail rules restrict a
//  process to only a specified set of path prefixes; any file access outside
//  those prefixes is denied.
//
//  This client subscribes to both lifecycle events (FORK, EXEC, EXIT) and file
//  auth events. Lifecycle events drive the jailed-process tracking map; file
//  auth events are evaluated against jail policy for tracked processes and
//  immediately allowed for all others.
//
//  The client subscribes only while at least one jail rule (managed or user)
//  exists, so a machine with no jail rules receives no jail events.
//
//  Fully isolated from the main ESInboundAdapter client — no audit tokens are
//  shared between the two ES clients.
//
//  Process identity key: (pid, pidVersion)
//  pidVersion increments on exec AND on fork (for the child). Using the full
//  audit token identity rather than just the PID prevents false inheritance
//  when a PID is reused after exit and protects against daemon()-style
//  double-fork patterns where the supervising intermediate process exits
//  quickly. Each (pid, pidVersion) pair uniquely identifies one process
//  image for the lifetime of the system.
//
//  Lifecycle:
//  * FORK  -> If the parent key is in the jailed set the child
//    inherits the same rule. Otherwise a direct signing-ID check is done.
//  * EXEC  -> The pre-exec token is atomically replaced with the
//    post-exec token so the process stays jailed across exec boundaries.
//  * EXIT  -> The (pid, pidVersion) key is removed. Children that inherited
//    the jail keep their own entries and remain jailed (orphan-safe).
//

import Foundation
import EndpointSecurity
import Security
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "es-jail-adapter")

// MARK: - ProcessKey

/// Composite identity key for a jailed process.
/// Using (pid, pidVersion) rather than pid alone prevents false inheritance
/// when a PID is reused after its previous occupant exits.
private struct ProcessKey: Hashable {
    let pid: pid_t
    let pidVersion: UInt32

    init(_ token: audit_token_t) {
        self.pid = pid_t(bitPattern: token.val.5)
        self.pidVersion = token.val.7
    }

    init(pid: pid_t, pidVersion: UInt32) {
        self.pid = pid
        self.pidVersion = pidVersion
    }
}

// MARK: - ESJailAdapter

final class ESJailAdapter {
    private let interactor: JailFilterInteractor
    private let processTree: ProcessTreeProtocol
    private let esJailAdapterQueue: DispatchQueue
    private let jailSweepQueue: DispatchQueue
    private let jailCascadeQueue: DispatchQueue
    private var client: OpaquePointer?
    private var sweepTimer: DispatchSourceTimer?
    private let rulesLock = OSAllocatedUnfairLock(initialState: [JailRule]())
    /// Maps each jailed process's (pid, pidVersion) to the jail rule ID that
    /// covers it. Populated for direct signature matches and inherited
    /// descendants. Each entry is independent — a child's entry survives its
    /// parent's exit, so orphaned processes remain correctly jailed.
    private let jailedProcessesLock = OSAllocatedUnfairLock(initialState: [ProcessKey: UUID]())
    private let jailCacheProcessor = JailFileAccessEventCacheDecisionProcessor()
    // Guards cacheable allows for processes that are not jailed against a
    // jail rule update, the same as the FAA client (GHSA-rcr3-g82g-pj64).
    private let jailPolicyGeneration = PolicyGeneration()
    private let subscriptionLock = OSAllocatedUnfairLock(initialState: JailSubscription())
    private let onJailedProcessSetChanged: @Sendable () -> Void

    init(
        interactor: JailFilterInteractor,
        processTree: ProcessTreeProtocol,
        onJailedProcessSetChanged: @escaping @Sendable () -> Void,
        esJailAdapterQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.es-jail-adapter", qos: .userInteractive),
        jailSweepQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.jail-sweep", qos: .background),
        jailCascadeQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.jail-cascade", qos: .background, attributes: .concurrent)
    ) {
        self.interactor = interactor
        self.processTree = processTree
        self.onJailedProcessSetChanged = onJailedProcessSetChanged
        self.esJailAdapterQueue = esJailAdapterQueue
        self.jailSweepQueue = jailSweepQueue
        self.jailCascadeQueue = jailCascadeQueue
    }

    // MARK: - Startup

    func start() {
        let interactor = self.interactor
        let esJailAdapterQueue = self.esJailAdapterQueue
        let jailedProcessesLock = self.jailedProcessesLock
        let rulesLock = self.rulesLock
        let jailCacheProcessor = self.jailCacheProcessor
        let jailPolicyGeneration = self.jailPolicyGeneration
        let onJailedProcessSetChanged = self.onJailedProcessSetChanged

        let result = es_new_client(&client) { esClient, message in
            let correlationID = UUID()

            guard let kind = ESJailEventKind(eventType: message.pointee.event_type) else {
                fatalError("ESJailAdapter: received unsubscribed event type \(message.pointee.event_type.rawValue)")
            }
            switch kind {

            // --- Lifecycle events: extract synchronously, dispatch with extracted values ---

            case .forkNotification:
                let parentKey = ProcessKey(message.pointee.process.pointee.audit_token)
                let child = message.pointee.event.fork.child.pointee
                let childKey = ProcessKey(child.audit_token)
                let signingID = ESInboundAdapter.string(from: child.signing_id)
                let teamID = ESInboundAdapter.string(from: child.team_id)
                let childIsPlatformBinary = child.is_platform_binary
                esJailAdapterQueue.async {
                    if let parentRuleID = jailedProcessesLock.withLock({ $0[parentKey] }) {
                        jailedProcessesLock.withLock { $0[childKey] = parentRuleID }
                        onJailedProcessSetChanged()
                        return
                    }
                    let rules = rulesLock.withLock { $0 }
                    guard !rules.isEmpty else { return }
                    let resolvedTeamID = childIsPlatformBinary ? appleTeamID : teamID
                    guard let rule = rules.first(where: { $0.jailedSignature.matches(resolvedTeamID: resolvedTeamID, signingID: signingID) }) else { return }
                    jailedProcessesLock.withLock { $0[childKey] = rule.id }
                    onJailedProcessSetChanged()
                }

            case .execNotification:
                let oldKey = ProcessKey(message.pointee.process.pointee.audit_token)
                let target = message.pointee.event.exec.target.pointee
                let newKey = ProcessKey(target.audit_token)
                let parentKey = ProcessKey(message.pointee.process.pointee.parent_audit_token)
                let signingID = ESInboundAdapter.string(from: target.signing_id)
                let teamID = ESInboundAdapter.string(from: target.team_id)
                let targetIsPlatformBinary = target.is_platform_binary
                esJailAdapterQueue.async {
                    let inherited = jailedProcessesLock.withLock { map -> Bool in
                        if let ruleID = map[oldKey] {
                            map.removeValue(forKey: oldKey)
                            map[newKey] = ruleID
                            return true
                        }
                        if let ruleID = map[parentKey] {
                            map[newKey] = ruleID
                            return true
                        }
                        return false
                    }
                    guard !inherited else {
                        onJailedProcessSetChanged()
                        return
                    }
                    let rules = rulesLock.withLock { $0 }
                    guard !rules.isEmpty else { return }
                    let resolvedTeamID = targetIsPlatformBinary ? appleTeamID : teamID
                    if let rule = rules.first(where: { $0.jailedSignature.matches(resolvedTeamID: resolvedTeamID, signingID: signingID) }) {
                        jailedProcessesLock.withLock { $0[newKey] = rule.id }
                        onJailedProcessSetChanged()
                    }
                }

            case .exitNotification:
                let key = ProcessKey(message.pointee.process.pointee.audit_token)
                esJailAdapterQueue.async {
                    let removedRuleID = jailedProcessesLock.withLock { $0.removeValue(forKey: key) }
                    guard removedRuleID != nil else { return }
                    onJailedProcessSetChanged()
                }

            // --- File auth events: retain, dispatch, release in all response paths ---

            case .fileAuthorization(let operation):
                es_retain_message(message)
                esJailAdapterQueue.async {
                    let key = ProcessKey(message.pointee.process.pointee.audit_token)
                    let policySnapshot = jailPolicyGeneration.snapshot()
                    guard let ruleID = jailedProcessesLock.withLock({ $0[key] }) else {
                        let nonJailedCache = jailCacheProcessor.decide(jailsConfigured: !rulesLock.withLock({ $0 }).isEmpty).shouldCache
                        jailPolicyGeneration.respondAllow(cacheable: nonJailedCache, decidedAt: policySnapshot) { cacheable in
                            switch operation {
                            case .open:
                                checkResponse(es_respond_flags_result(esClient, message, UInt32.max, cacheable), client: .jail)
                            case .rename, .unlink, .link, .create, .truncate, .copyfile, .readdir, .exchangedata, .clone:
                                checkResponse(es_respond_auth_result(esClient, message, ES_AUTH_RESULT_ALLOW, cacheable), client: .jail)
                            }
                        }
                        es_release_message(message)
                        return
                    }

                    switch operation {
                    case .open where message.pointee.event.open.file.pointee.path.data == nil:
                        checkResponse(es_respond_flags_result(esClient, message, UInt32(message.pointee.event.open.fflag), false), client: .jail)
                        es_release_message(message)
                    case .open:
                        interactor.handleJailEventSync(ESInboundAdapter.openFileEvent(from: message, esClient: esClient, clientName: .jail, correlationID: correlationID), jailRuleID: ruleID)
                    case .rename:
                        let path = ESInboundAdapter.string(from: message.pointee.event.rename.source.pointee.path)
                        let secondaryPath = ESInboundAdapter.renameDestinationPath(from: message.pointee.event.rename)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .rename, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID), jailRuleID: ruleID)
                    case .unlink:
                        let path = ESInboundAdapter.string(from: message.pointee.event.unlink.target.pointee.path)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .unlink, accessKind: .write, path: path, correlationID: correlationID), jailRuleID: ruleID)
                    case .link:
                        let path = ESInboundAdapter.string(from: message.pointee.event.link.source.pointee.path)
                        let secondaryPath = ESInboundAdapter.linkDestinationPath(from: message.pointee.event.link)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .link, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID), jailRuleID: ruleID)
                    case .create:
                        let path = ESInboundAdapter.createEventPath(from: message.pointee.event.create)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .create, accessKind: .write, path: path, correlationID: correlationID), jailRuleID: ruleID)
                    case .truncate:
                        let path = ESInboundAdapter.string(from: message.pointee.event.truncate.target.pointee.path)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .truncate, accessKind: .write, path: path, correlationID: correlationID), jailRuleID: ruleID)
                    case .copyfile:
                        let path = ESInboundAdapter.string(from: message.pointee.event.copyfile.source.pointee.path)
                        let secondaryPath = ESInboundAdapter.copyfileDestinationPath(from: message.pointee.event.copyfile)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .copyfile, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID), jailRuleID: ruleID)
                    case .readdir:
                        let path = ESInboundAdapter.string(from: message.pointee.event.readdir.target.pointee.path)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .readdir, accessKind: .read, path: path, correlationID: correlationID), jailRuleID: ruleID)
                    case .exchangedata:
                        let path = ESInboundAdapter.string(from: message.pointee.event.exchangedata.file1.pointee.path)
                        let secondaryPath = ESInboundAdapter.string(from: message.pointee.event.exchangedata.file2.pointee.path)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .exchangedata, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID), jailRuleID: ruleID)
                    case .clone:
                        let path = ESInboundAdapter.string(from: message.pointee.event.clone.source.pointee.path)
                        let secondaryPath = ESInboundAdapter.cloneDestinationPath(from: message.pointee.event.clone)
                        interactor.handleJailEventSync(ESInboundAdapter.fileAuthEvent(from: message, esClient: esClient, clientName: .jail, operation: .clone, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID), jailRuleID: ruleID)
                    }
                }
            }
        }

        guard result == ES_NEW_CLIENT_RESULT_SUCCESS else {
            logger.fault("ESJailAdapter: failed to create ES client: \(result.rawValue)")
            exit(EXIT_FAILURE)
        }

        followJailRules()
    }

    // MARK: - Subscription

    private func followJailRules() {
        guard let client else { return }
        subscriptionLock.withLock { subscription in
            let rules = rulesLock.withLock { $0 }
            switch subscription.change(for: rules) {
            case .subscribe:
                subscribe(client)
            case .unsubscribe:
                unsubscribe(client)
            case .unchanged:
                break
            }
        }
    }

    private func subscribe(_ client: OpaquePointer) {
        let eventTypes = ESJailEventKind.subscribedEventTypes
        guard es_subscribe(client, eventTypes, UInt32(eventTypes.count)) == ES_RETURN_SUCCESS else {
            logger.fault("ESJailAdapter: failed to subscribe to ES events")
            exit(EXIT_FAILURE)
        }
        logger.notice("ESJailAdapter: subscribed — at least one jail rule exists")
    }

    private func unsubscribe(_ client: OpaquePointer) {
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS else {
            logger.fault("ESJailAdapter: failed to unsubscribe from ES events — the jail client still receives events with no jail rules")
            return
        }
        logger.notice("ESJailAdapter: unsubscribed — no jail rules exist")
        let hadJailedProcesses = jailedProcessesLock.withLock { map -> Bool in
            defer { map.removeAll() }
            return !map.isEmpty
        }
        guard hadJailedProcesses else { return }
        onJailedProcessSetChanged()
    }

    // MARK: - Rule updates

    /// Sets the rules, then advances the generation, then subscribes or
    /// unsubscribes the client to match the rules, then clears the ES cache.
    /// An allow decided with the old rules is then sent before the clear, or
    /// sent without the cache flag.
    func updateJailRules(_ rules: [JailRule]) {
        rulesLock.withLock { $0 = rules }
        jailPolicyGeneration.advance()
        followJailRules()
        if let client {
            checkCacheClear(es_clear_cache(client), client: .jail)
        }
    }

    func clearCache() {
        guard let client else { return }
        checkCacheClear(es_clear_cache(client), client: .jail)
    }

    func activeJailedPIDs() -> Set<pid_t> {
        jailedProcessesLock.withLock { Set($0.keys.map(\.pid)) }
    }

    // MARK: - Sweep

    func startSweepTimer() {
        let timer = DispatchSource.makeTimerSource(queue: jailSweepQueue)
        timer.schedule(deadline: .now() + .seconds(10), repeating: .seconds(10))
        timer.setEventHandler { [weak self] in self?.sweepJailedProcesses() }
        timer.resume()
        sweepTimer = timer
    }

    private func sweepJailedProcesses() {
        let rules = rulesLock.withLock { $0 }
        guard !rules.isEmpty else { return }

        let allRecords = processTree.allRecords()
        let currentJailed = jailedProcessesLock.withLock { $0 }

        var newlyJailed: [(key: ProcessKey, ruleID: UUID, pid: pid_t)] = []
        for record in allRecords {
            let key = ProcessKey(pid: record.identity.pid, pidVersion: record.identity.pidVersion)
            guard currentJailed[key] == nil else { continue }
            guard let rule = rules.first(where: {
                $0.jailedSignature.matches(resolvedTeamID: record.teamID, signingID: record.signingID)
            }) else { continue }
            newlyJailed.append((key: key, ruleID: rule.id, pid: record.identity.pid))
        }

        guard !newlyJailed.isEmpty else { return }

        jailedProcessesLock.withLock {
            for entry in newlyJailed { $0[entry.key] = entry.ruleID }
        }
        if let client { checkCacheClear(es_clear_cache(client), client: .jail) }
        onJailedProcessSetChanged()
        logger.info("ESJailAdapter sweep: added \(newlyJailed.count, privacy: .public) untracked processes to jail")

        let seeds = newlyJailed.map { (pid: $0.pid, ruleID: $0.ruleID) }
        jailCascadeQueue.async { [self] in
            cascadeJailToDescendants(seeds: seeds, allRecords: allRecords)
        }
    }

    private func cascadeJailToDescendants(seeds: [(pid: pid_t, ruleID: UUID)], allRecords: [ProcessRecord]) {
        var frontier = seeds
        var visited = Set(seeds.map { $0.pid })

        while !frontier.isEmpty {
            let parentMap = Dictionary(uniqueKeysWithValues: frontier.map { ($0.pid, $0.ruleID) })
            var nextFrontier: [(pid: pid_t, ruleID: UUID)] = []
            var batch: [(ProcessKey, UUID)] = []

            for record in allRecords {
                guard let ruleID = parentMap[record.parentIdentity.pid] else { continue }
                let childPID = record.identity.pid
                guard !visited.contains(childPID) else { continue }
                let key = ProcessKey(pid: childPID, pidVersion: record.identity.pidVersion)
                guard !jailedProcessesLock.withLock({ $0[key] != nil }) else { continue }
                visited.insert(childPID)
                batch.append((key, ruleID))
                nextFrontier.append((pid: childPID, ruleID: ruleID))
            }

            if !batch.isEmpty {
                jailedProcessesLock.withLock {
                    for (key, ruleID) in batch { $0[key] = ruleID }
                }
                if let client { checkCacheClear(es_clear_cache(client), client: .jail) }
                onJailedProcessSetChanged()
                logger.info("ESJailAdapter cascade: jailed \(batch.count, privacy: .public) descendant processes")
            }

            frontier = nextFrontier
        }
    }
}
