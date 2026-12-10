//
//  XPCProtocol.swift
//  clearancekit
//
//  Created by Craig J. Bass on 26/01/2026.
//

import Foundation

// MARK: - Constants

public enum XPCConstants {
    public static let serviceName = "\(SigningIdentity.bundlePrefix).opfilter"
    public static let protocolVersion = "2.0"
    public static let teamID = SigningIdentity.teamID
    public static let bundleIDPrefix = SigningIdentity.bundlePrefix
    // Note: Not based on bundle ID, so that profiles are transferable
    // between forks and upstream builds of clearancekit.
    public static let managedPreferencesDomain = "uk.craigbass.clearancekit"
}

// MARK: - AncestorInfo

@objc(AncestorInfo)
public class AncestorInfo: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    @objc public let path: String
    @objc public let teamID: String
    @objc public let signingID: String
    @objc public let uid: UInt32
    @objc public let gid: UInt32

    public init(path: String, teamID: String, signingID: String, uid: UInt32 = 0, gid: UInt32 = 0) {
        self.path = path
        self.teamID = teamID
        self.signingID = signingID
        self.uid = uid
        self.gid = gid
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard let path = coder.decodeObject(of: NSString.self, forKey: "path") as String? else { return nil }
        self.path = path
        self.teamID = (coder.decodeObject(of: NSString.self, forKey: "teamID") as String?) ?? ""
        self.signingID = (coder.decodeObject(of: NSString.self, forKey: "signingID") as String?) ?? ""
        self.uid = UInt32(bitPattern: coder.decodeInt32(forKey: "uid"))
        self.gid = UInt32(bitPattern: coder.decodeInt32(forKey: "gid"))
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(path as NSString, forKey: "path")
        coder.encode(teamID as NSString, forKey: "teamID")
        coder.encode(signingID as NSString, forKey: "signingID")
        coder.encode(Int32(bitPattern: uid), forKey: "uid")
        coder.encode(Int32(bitPattern: gid), forKey: "gid")
    }
}

// MARK: - FolderOpenEvent

@objc(FolderOpenEvent)
public class FolderOpenEvent: NSObject, NSSecureCoding {
    public static var supportsSecureCoding: Bool { true }

    @objc public let eventID: UUID
    @objc public let operation: String
    @objc public let path: String
    @objc public let secondaryPath: String?
    @objc public let timestamp: Date
    @objc public let processID: Int32
    @objc public let processPath: String
    @objc public let teamID: String
    @objc public let signingID: String
    @objc public let uid: UInt32
    @objc public let accessAllowed: Bool
    @objc public let decisionReason: String
    @objc public let ancestors: [AncestorInfo]
    public let matchedRuleID: UUID?
    public let jailedRuleID: UUID?
    @objc public let responsibleProcessPath: String?
    @objc public let responsibleSigningID: String?
    @objc public let responsibleTeamID: String?
    public let notificationPolicy: NotificationPolicy

    public var isQuietDeny: Bool {
        !accessAllowed && notificationPolicy == .quiet
    }

    public init(
        operation: String = "open",
        path: String,
        secondaryPath: String? = nil,
        timestamp: Date,
        processID: Int32,
        processPath: String,
        teamID: String = "",
        signingID: String = "",
        uid: UInt32 = 0,
        accessAllowed: Bool = true,
        decisionReason: String = "",
        ancestors: [AncestorInfo] = [],
        matchedRuleID: UUID? = nil,
        jailedRuleID: UUID? = nil,
        responsibleProcessPath: String? = nil,
        responsibleSigningID: String? = nil,
        responsibleTeamID: String? = nil,
        notificationPolicy: NotificationPolicy,
        eventID: UUID = UUID()
    ) {
        self.eventID = eventID
        self.operation = operation
        self.path = path
        self.secondaryPath = secondaryPath
        self.timestamp = timestamp
        self.processID = processID
        self.processPath = processPath
        self.teamID = teamID
        self.signingID = signingID
        self.uid = uid
        self.accessAllowed = accessAllowed
        self.decisionReason = decisionReason
        self.ancestors = ancestors
        self.matchedRuleID = matchedRuleID
        self.jailedRuleID = jailedRuleID
        self.responsibleProcessPath = responsibleProcessPath
        self.responsibleSigningID = responsibleSigningID
        self.responsibleTeamID = responsibleTeamID
        self.notificationPolicy = notificationPolicy
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard let path = coder.decodeObject(of: NSString.self, forKey: "path") as String?,
              let timestamp = coder.decodeObject(of: NSDate.self, forKey: "timestamp") as Date?,
              let processPath = coder.decodeObject(of: NSString.self, forKey: "processPath") as String? else {
            return nil
        }
        // An opfilter older than v3.1 sends no event ID, and the app needs
        // one to list the event. An opfilter older than v4.2 sends no
        // operation, because it reported only open events.
        self.eventID = (coder.decodeObject(of: NSUUID.self, forKey: "eventID") as UUID?) ?? UUID()
        self.operation = (coder.decodeObject(of: NSString.self, forKey: "operation") as String?) ?? "open"
        self.path = path
        self.secondaryPath = coder.decodeObject(of: NSString.self, forKey: "secondaryPath") as String?
        self.timestamp = timestamp
        self.processID = coder.decodeInt32(forKey: "processID")
        self.processPath = processPath
        self.teamID = (coder.decodeObject(of: NSString.self, forKey: "teamID") as String?) ?? ""
        self.signingID = (coder.decodeObject(of: NSString.self, forKey: "signingID") as String?) ?? ""
        self.uid = UInt32(bitPattern: coder.decodeInt32(forKey: "uid"))
        self.accessAllowed = coder.decodeBool(forKey: "accessAllowed")
        self.decisionReason = (coder.decodeObject(of: NSString.self, forKey: "decisionReason") as String?) ?? ""
        let decoded = coder.decodeObject(of: [NSArray.self, AncestorInfo.self], forKey: "ancestors") as? NSArray
        self.ancestors = decoded?.compactMap { $0 as? AncestorInfo } ?? []
        self.matchedRuleID = coder.decodeObject(of: NSUUID.self, forKey: "matchedRuleID") as UUID?
        self.jailedRuleID = coder.decodeObject(of: NSUUID.self, forKey: "jailedRuleID") as UUID?
        self.responsibleProcessPath = coder.decodeObject(of: NSString.self, forKey: "responsibleProcessPath") as String?
        self.responsibleSigningID = coder.decodeObject(of: NSString.self, forKey: "responsibleSigningID") as String?
        self.responsibleTeamID = coder.decodeObject(of: NSString.self, forKey: "responsibleTeamID") as String?
        // An older opfilter omits the key, and decodeInteger returns 0 (.notify).
        // An unknown value from a newer opfilter also notifies, so no deny is hidden.
        self.notificationPolicy = NotificationPolicy(rawValue: coder.decodeInteger(forKey: "notificationPolicy")) ?? .notify
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(eventID as NSUUID, forKey: "eventID")
        coder.encode(operation as NSString, forKey: "operation")
        coder.encode(path as NSString, forKey: "path")
        if let secondaryPath { coder.encode(secondaryPath as NSString, forKey: "secondaryPath") }
        coder.encode(timestamp as NSDate, forKey: "timestamp")
        coder.encode(processID, forKey: "processID")
        coder.encode(processPath as NSString, forKey: "processPath")
        coder.encode(teamID as NSString, forKey: "teamID")
        coder.encode(signingID as NSString, forKey: "signingID")
        coder.encode(Int32(bitPattern: uid), forKey: "uid")
        coder.encode(accessAllowed, forKey: "accessAllowed")
        coder.encode(decisionReason as NSString, forKey: "decisionReason")
        coder.encode(ancestors as NSArray, forKey: "ancestors")
        if let matchedRuleID { coder.encode(matchedRuleID as NSUUID, forKey: "matchedRuleID") }
        if let jailedRuleID { coder.encode(jailedRuleID as NSUUID, forKey: "jailedRuleID") }
        if let responsibleProcessPath { coder.encode(responsibleProcessPath as NSString, forKey: "responsibleProcessPath") }
        if let responsibleSigningID { coder.encode(responsibleSigningID as NSString, forKey: "responsibleSigningID") }
        if let responsibleTeamID { coder.encode(responsibleTeamID as NSString, forKey: "responsibleTeamID") }
        coder.encode(notificationPolicy.rawValue, forKey: "notificationPolicy")
    }

    public override var description: String {
        "FolderOpenEvent(path: \(path), pid: \(processID), processPath: \(processPath), teamID: \(teamID), signingID: \(signingID), allowed: \(accessAllowed), reason: \(decisionReason))"
    }
}

// MARK: - RunningProcessInfo

@objc(RunningProcessInfo)
public class RunningProcessInfo: NSObject, NSSecureCoding {
    public static var supportsSecureCoding: Bool { true }

    @objc public let pid: Int32
    @objc public let pidVersion: UInt32
    @objc public let parentPID: Int32
    @objc public let parentPIDVersion: UInt32
    @objc public let path: String
    @objc public let teamID: String
    @objc public let signingID: String
    @objc public let uid: UInt32
    @objc public let gid: UInt32
    @objc public let lifecycle: ProcessLifecycle

    public init(pid: Int32, pidVersion: UInt32, parentPID: Int32, parentPIDVersion: UInt32, path: String, teamID: String, signingID: String, uid: UInt32, gid: UInt32, lifecycle: ProcessLifecycle) {
        self.pid = pid
        self.pidVersion = pidVersion
        self.parentPID = parentPID
        self.parentPIDVersion = parentPIDVersion
        self.path = path
        self.teamID = teamID
        self.signingID = signingID
        self.uid = uid
        self.gid = gid
        self.lifecycle = lifecycle
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard let path = coder.decodeObject(of: NSString.self, forKey: "path") as String? else { return nil }
        let lifecycle = ProcessLifecycle(rawValue: coder.decodeInteger(forKey: "lifecycle")) ?? .unrecognized
        self.pid = coder.decodeInt32(forKey: "pid")
        self.pidVersion = UInt32(bitPattern: coder.decodeInt32(forKey: "pidVersion"))
        self.parentPID = coder.decodeInt32(forKey: "parentPID")
        self.parentPIDVersion = UInt32(bitPattern: coder.decodeInt32(forKey: "parentPIDVersion"))
        self.path = path
        self.teamID = (coder.decodeObject(of: NSString.self, forKey: "teamID") as String?) ?? ""
        self.signingID = (coder.decodeObject(of: NSString.self, forKey: "signingID") as String?) ?? ""
        self.uid = UInt32(bitPattern: coder.decodeInt32(forKey: "uid"))
        self.gid = UInt32(bitPattern: coder.decodeInt32(forKey: "gid"))
        self.lifecycle = lifecycle
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(pid, forKey: "pid")
        coder.encode(Int32(bitPattern: pidVersion), forKey: "pidVersion")
        coder.encode(parentPID, forKey: "parentPID")
        coder.encode(Int32(bitPattern: parentPIDVersion), forKey: "parentPIDVersion")
        coder.encode(path as NSString, forKey: "path")
        coder.encode(teamID as NSString, forKey: "teamID")
        coder.encode(signingID as NSString, forKey: "signingID")
        coder.encode(Int32(bitPattern: uid), forKey: "uid")
        coder.encode(Int32(bitPattern: gid), forKey: "gid")
        coder.encode(lifecycle.rawValue, forKey: "lifecycle")
    }
}

// MARK: - SignatureIssueNotification

/// Each field holds the JSON of one suspect table. A table that verified
/// holds an empty JSON array. The fields after `suspectAllowlistData` came
/// later: an older app ignores their keys, and an older opfilter does not
/// send them, so they decode as nil.
@objc(SignatureIssueNotification)
public class SignatureIssueNotification: NSObject, NSSecureCoding {
    public static var supportsSecureCoding: Bool { true }

    @objc public let suspectRulesData: NSData?
    @objc public let suspectAllowlistData: NSData?
    @objc public let suspectAncestorAllowlistData: NSData?
    @objc public let suspectQuietListData: NSData?
    @objc public let suspectJailRulesData: NSData?
    @objc public let suspectBundleUpdaterSignaturesData: NSData?
    @objc public let suspectDisabledBaselineSigningIDsData: NSData?
    @objc public let suspectFeatureFlagsData: NSData?
    @objc public let suspectCELRulesData: NSData?

    public init(
        suspectRulesData: NSData?,
        suspectAllowlistData: NSData?,
        suspectAncestorAllowlistData: NSData?,
        suspectQuietListData: NSData?,
        suspectJailRulesData: NSData?,
        suspectBundleUpdaterSignaturesData: NSData?,
        suspectDisabledBaselineSigningIDsData: NSData?,
        suspectFeatureFlagsData: NSData?,
        suspectCELRulesData: NSData?
    ) {
        self.suspectRulesData = suspectRulesData
        self.suspectAllowlistData = suspectAllowlistData
        self.suspectAncestorAllowlistData = suspectAncestorAllowlistData
        self.suspectQuietListData = suspectQuietListData
        self.suspectJailRulesData = suspectJailRulesData
        self.suspectBundleUpdaterSignaturesData = suspectBundleUpdaterSignaturesData
        self.suspectDisabledBaselineSigningIDsData = suspectDisabledBaselineSigningIDsData
        self.suspectFeatureFlagsData = suspectFeatureFlagsData
        self.suspectCELRulesData = suspectCELRulesData
        super.init()
    }

    public required init?(coder: NSCoder) {
        self.suspectRulesData = coder.decodeObject(of: NSData.self, forKey: "suspectRulesData")
        self.suspectAllowlistData = coder.decodeObject(of: NSData.self, forKey: "suspectAllowlistData")
        self.suspectAncestorAllowlistData = coder.decodeObject(of: NSData.self, forKey: "suspectAncestorAllowlistData")
        self.suspectQuietListData = coder.decodeObject(of: NSData.self, forKey: "suspectQuietListData")
        self.suspectJailRulesData = coder.decodeObject(of: NSData.self, forKey: "suspectJailRulesData")
        self.suspectBundleUpdaterSignaturesData = coder.decodeObject(of: NSData.self, forKey: "suspectBundleUpdaterSignaturesData")
        self.suspectDisabledBaselineSigningIDsData = coder.decodeObject(of: NSData.self, forKey: "suspectDisabledBaselineSigningIDsData")
        self.suspectFeatureFlagsData = coder.decodeObject(of: NSData.self, forKey: "suspectFeatureFlagsData")
        self.suspectCELRulesData = coder.decodeObject(of: NSData.self, forKey: "suspectCELRulesData")
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(suspectRulesData, forKey: "suspectRulesData")
        coder.encode(suspectAllowlistData, forKey: "suspectAllowlistData")
        coder.encode(suspectAncestorAllowlistData, forKey: "suspectAncestorAllowlistData")
        coder.encode(suspectQuietListData, forKey: "suspectQuietListData")
        coder.encode(suspectJailRulesData, forKey: "suspectJailRulesData")
        coder.encode(suspectBundleUpdaterSignaturesData, forKey: "suspectBundleUpdaterSignaturesData")
        coder.encode(suspectDisabledBaselineSigningIDsData, forKey: "suspectDisabledBaselineSigningIDsData")
        coder.encode(suspectFeatureFlagsData, forKey: "suspectFeatureFlagsData")
        coder.encode(suspectCELRulesData, forKey: "suspectCELRulesData")
    }
}

// MARK: - TamperAttemptEvent

@objc(TamperAttemptEvent)
public class TamperAttemptEvent: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    @objc public let eventID: UUID
    @objc public let timestamp: Date
    @objc public let sourcePID: Int32
    @objc public let sourcePIDVersion: UInt32
    @objc public let teamID: String
    @objc public let signingID: String
    /// "signal" or "proc_suspend_resume"
    @objc public let esEventType: String

    public init(
        sourcePID: Int32,
        sourcePIDVersion: UInt32,
        teamID: String,
        signingID: String,
        esEventType: String,
        timestamp: Date = Date(),
        eventID: UUID = UUID()
    ) {
        self.eventID = eventID
        self.timestamp = timestamp
        self.sourcePID = sourcePID
        self.sourcePIDVersion = sourcePIDVersion
        self.teamID = teamID
        self.signingID = signingID
        self.esEventType = esEventType
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard let timestamp = coder.decodeObject(of: NSDate.self, forKey: "timestamp") as Date?,
              let eventID = coder.decodeObject(of: NSUUID.self, forKey: "eventID") as UUID? else { return nil }
        self.eventID = eventID
        self.timestamp = timestamp
        self.sourcePID = coder.decodeInt32(forKey: "sourcePID")
        self.sourcePIDVersion = UInt32(bitPattern: coder.decodeInt32(forKey: "sourcePIDVersion"))
        self.teamID = (coder.decodeObject(of: NSString.self, forKey: "teamID") as String?) ?? ""
        self.signingID = (coder.decodeObject(of: NSString.self, forKey: "signingID") as String?) ?? ""
        self.esEventType = (coder.decodeObject(of: NSString.self, forKey: "esEventType") as String?) ?? ""
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(eventID as NSUUID, forKey: "eventID")
        coder.encode(timestamp as NSDate, forKey: "timestamp")
        coder.encode(sourcePID, forKey: "sourcePID")
        coder.encode(Int32(bitPattern: sourcePIDVersion), forKey: "sourcePIDVersion")
        coder.encode(teamID as NSString, forKey: "teamID")
        coder.encode(signingID as NSString, forKey: "signingID")
        coder.encode(esEventType as NSString, forKey: "esEventType")
    }
}

// MARK: - Service Protocol (exposed by opfilter)
//
// Called by the GUI app:  registerClient / unregisterClient /
//                          fetchRecentEvents / addRule / updateRule / removeRule / requestResync

@objc(ServiceProtocol)
public protocol ServiceProtocol {
    // GUI registration
    func registerClient(withReply reply: @escaping (Bool) -> Void)
    func unregisterClient(withReply reply: @escaping (Bool) -> Void)
    func fetchRecentEvents(withReply reply: @escaping ([FolderOpenEvent]) -> Void)

    // Version query — GUI asks for opfilter build version to detect stale components.
    func fetchVersionInfo(withReply reply: @escaping (_ serviceVersion: NSString) -> Void)

    // User-rule mutations (GUI → opfilter). Opfilter stores, then applies merged
    // policy directly and pushes updated user rules to all GUI clients.
    func addRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void)
    func updateRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void)
    func removeRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void)

    // User allowlist mutations (GUI → opfilter). Opfilter stores, then applies merged
    // allowlist directly and pushes updated user entries to all GUI clients.
    func addAllowlistEntry(_ entryData: NSData, withReply reply: @escaping (Bool) -> Void)
    func removeAllowlistEntry(_ entryID: NSUUID, withReply reply: @escaping (Bool) -> Void)

    // User ancestor-allowlist mutations (GUI → opfilter). Opfilter stores, then applies
    // the merged ancestor allowlist and pushes updates to all GUI clients.
    func addAncestorAllowlistEntry(_ entryData: NSData, withReply reply: @escaping (Bool) -> Void)
    func removeAncestorAllowlistEntry(_ entryID: NSUUID, withReply reply: @escaping (Bool) -> Void)

    func addQuietListEntry(_ entryData: NSData, withReply reply: @escaping (Bool) -> Void)
    func removeQuietListEntry(_ entryID: NSUUID, withReply reply: @escaping (Bool) -> Void)

    // User jail-rule mutations (GUI → opfilter). Opfilter stores, then applies merged
    // jail rules directly and pushes updated user jail rules to all GUI clients.
    func addJailRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void)
    func updateJailRule(_ ruleData: NSData, withReply reply: @escaping (Bool) -> Void)
    func removeJailRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void)

    // GUI requests a full status resync. Opfilter pushes the current user-rule
    // and allowlist snapshots back to the caller.
    func requestResync(withReply reply: @escaping () -> Void)

    // Returns a snapshot of all running processes with code-signing information.
    func fetchProcessList(withReply reply: @escaping ([RunningProcessInfo]) -> Void)

    // Returns the subset of running processes currently tracked as jailed by the extension.
    // The app uses this read when opfilter has a different build, and opfilter keeps
    // this selector for at least one release so an older app can still call it (AR-16).
    func fetchActiveJailedProcesses(withReply reply: @escaping ([RunningProcessInfo]) -> Void)

    // Subscribes the caller to activeJailedProcessesUpdated pushes for the life of the
    // connection and replies with the current active jailed processes. The app calls
    // this only when opfilter has the same build as the app (ADR-A11), because an
    // older opfilter invalidates the connection on a selector that it does not know.
    func beginActiveJailedProcessStream(withReply reply: @escaping ([RunningProcessInfo]) -> Void)

    // Returns a snapshot of all ProcessRecord entries currently held in the extension's ProcessTree.
    func fetchProcessTree(withReply reply: @escaping ([RunningProcessInfo]) -> Void)

    // Discovery mode: temporarily monitor /Users so opfilter delivers events
    // for apps that have no policy rules yet. Call endDiscovery when done.
    func beginDiscovery(withReply reply: @escaping () -> Void)
    func endDiscovery(withReply reply: @escaping () -> Void)

    // Allow-event stream: the GUI subscribes when the events screen is
    // visible and unsubscribes when the screen leaves view or the window hides.
    func beginAllowEventStream(withReply reply: @escaping (Bool) -> Void)
    func endAllowEventStream(withReply reply: @escaping (Bool) -> Void)

    // Quiet-deny stream: denies from quiet-list processes reach the GUI only
    // while it is subscribed. The GUI subscribes when the user shows them.
    func beginQuietEventStream(withReply reply: @escaping (Bool) -> Void)
    func endQuietEventStream(withReply reply: @escaping (Bool) -> Void)

    // Metrics-event stream: the GUI subscribes when the metrics screen is
    // visible and unsubscribes when it leaves view or the window hides.
    // Opfilter halts the 1Hz sampling timer when no client is subscribed.
    func beginMetricsEventStream(withReply reply: @escaping (Bool) -> Void)
    func endMetricsEventStream(withReply reply: @escaping (Bool) -> Void)

    // CEL shadow stream: the GUI subscribes when the differences screen is visible
    // and replies with the buffered mismatches and the current compile failures.
    // The app calls this only when opfilter has the same build as the app (ADR-A11),
    // because an older opfilter invalidates the connection on a selector that it
    // does not know. The counters reach the GUI in the metrics snapshot.
    func beginCELShadowStream(withReply reply: @escaping (CELShadowStreamState) -> Void)
    func endCELShadowStream(withReply reply: @escaping (Bool) -> Void)

    // CEL rule mutations (GUI → opfilter). The NSData holds the Codable encoding
    // of a CELRuleDefinition. opfilter compiles the rule before it stores it and
    // replies with the outcome. The app calls these, beginCELRuleStream and
    // setCELEngineDecides only when opfilter has the same build as the app
    // (ADR-A11).
    func addCELRule(_ definition: NSData, withReply reply: @escaping (CELRuleSaveOutcome) -> Void)
    func updateCELRule(_ definition: NSData, withReply reply: @escaping (CELRuleSaveOutcome) -> Void)
    func removeCELRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void)
    // CEL rule stream: replies with the current user and MDM CEL rules, their
    // compile failures and the engine flag, then opfilter pushes
    // celRulesUpdated to this client until the connection closes.
    func beginCELRuleStream(withReply reply: @escaping (CELRuleListState) -> Void)
    // Sets the cel_engine_decides feature flag. The new value reaches the GUI
    // in celRulesUpdated.
    func setCELEngineDecides(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)

    // Database signature issue resolution. The GUI calls one of these after it
    // presents the issue to the user and obtains Touch ID authorisation.
    // approveSignatureIssue: opfilter re-signs each suspect table and loads it.
    // rejectSignatureIssue: opfilter writes each suspect table as empty.
    // A table that verified keeps its rows in both cases.
    func approveSignatureIssue(withReply reply: @escaping () -> Void)
    func rejectSignatureIssue(withReply reply: @escaping () -> Void)

    // Replaced by approveSignatureIssue and rejectSignatureIssue. opfilter keeps
    // this selector for one release so an older app can still call it (AR-16).
    func resolveSignatureIssue(approved: Bool, withReply reply: @escaping () -> Void)

    // Returns the current pending signature-issue notification, or nil if no
    // suspect data is waiting for user resolution. The GUI calls this on every
    // successful connect so the suspect dialog reliably surfaces after opfilter
    // restarts, regardless of broadcast-timing races with the connection setup.
    func fetchPendingSignatureIssue(withReply reply: @escaping (SignatureIssueNotification?) -> Void)

    // Retired: jail enforcement follows the jail rules. Opfilter always replies
    // false. The selector stays for version compatibility (AR-16).
    func setJailEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)

    // MCP server toggle. Persisted in the feature_flags table with tamper-resistant
    // signature. On signature failure the flag defaults to disabled.
    func setMCPEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)

    // Bundle (app) tamper-protection toggle. Persisted in the feature_flags table
    // with tamper-resistant signature. On signature failure the flag defaults to
    // enabled so the kill switch fails closed.
    func setBundleProtectionEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)

    // Advanced-mode UI toggle. Persisted in the feature_flags table. When off
    // the GUI hides power-user sidebar entries. Defaults to disabled.
    func setAdvancedModeEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)

    // CEL shadow-mode toggle. Persisted in the feature_flags table. When on,
    // opfilter evaluates CEL policy alongside the existing policy for comparison.
    // Defaults to disabled, including when the feature_flags signature check fails.
    func setCELShadowModeEnabled(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)

    // Returns a snapshot of recent tamper attempt events.
    func fetchRecentTamperEvents(withReply reply: @escaping ([TamperAttemptEvent]) -> Void)

    // Bundle updater signature mutations (GUI → opfilter). Opfilter stores, signs,
    // and pushes the updated list to all GUI clients.
    func saveBundleUpdaterSignatures(_ signaturesData: NSData, withReply reply: @escaping (Bool) -> Void)
    // Replaces the user list of baseline allowlist signing IDs to remove
    // (a JSON-encoded [String]) and pushes the result to all GUI clients.
    func saveUserDisabledBaselineSigningIDs(_ signingIDsData: NSData, withReply reply: @escaping (Bool) -> Void)
    // Sets the user value of the audit log privacy setting (a JSON-encoded
    // AuditLogSensitiveFields) and pushes the setting to all GUI clients. The
    // reply is a JSON-encoded AuditLogPrivacyChangeOutcome.
    func setAuditLogSensitiveFields(_ sensitiveFieldsData: NSData, withReply reply: @escaping (NSData) -> Void)
    // Sets the user value of the audit log allow decisions setting (a
    // JSON-encoded AuditLogAllowDecisions) and pushes the setting to all GUI
    // clients. The reply is a JSON-encoded AuditLogAllowDecisionsChangeOutcome.
    func setAuditLogAllowDecisions(_ allowDecisionsData: NSData, withReply reply: @escaping (NSData) -> Void)
    // Sets whether the MCP server exposes the quiet list tools (a JSON-encoded
    // MCPQuietListToolsAccess) and pushes the value to all GUI clients. The
    // reply is a JSON-encoded MCPQuietListToolsChangeOutcome.
    func setMCPQuietListToolsAccess(_ accessData: NSData, withReply reply: @escaping (NSData) -> Void)
}

// MARK: - Client Protocol (exported by the GUI app for opfilter callbacks)

@objc(ClientProtocol)
public protocol ClientProtocol {
    func folderOpened(_ event: FolderOpenEvent)
    // Opfilter pushes the authoritative rule snapshots on connect (via requestResync)
    // and whenever the respective tier changes.
    func managedRulesUpdated(_ rulesData: NSData)
    func userRulesUpdated(_ rulesData: NSData)
    func managedAllowlistUpdated(_ allowlistData: NSData)
    func userAllowlistUpdated(_ allowlistData: NSData)
    func managedAncestorAllowlistUpdated(_ allowlistData: NSData)
    func userAncestorAllowlistUpdated(_ allowlistData: NSData)
    func managedQuietListUpdated(_ quietListData: NSData)
    func quietListUpdated(_ quietListData: NSData)
    func managedJailRulesUpdated(_ rulesData: NSData)
    func userJailRulesUpdated(_ rulesData: NSData)
    // Retired: jail enforcement follows the jail rules. Opfilter no longer
    // sends this push. The selector stays for version compatibility (AR-16).
    func jailEnabledUpdated(_ enabled: Bool)
    // Opfilter pushes the current MCP-enabled feature flag on connect and whenever
    // it changes. The GUI starts or stops the MCP server accordingly.
    func mcpEnabledUpdated(_ enabled: Bool)
    // Opfilter pushes the current bundle-protection feature flag on connect and
    // whenever it changes. The GUI reflects this in the App Tamper Protection toggle.
    func bundleProtectionEnabledUpdated(_ enabled: Bool)
    // Opfilter pushes the current advanced-mode feature flag on connect and
    // whenever it changes. The GUI uses this to show/hide power-user sidebar items.
    func advancedModeEnabledUpdated(_ enabled: Bool)
    // Opfilter pushes the current CEL shadow-mode feature flag on connect and
    // whenever it changes.
    func celShadowModeEnabledUpdated(_ enabled: Bool)
    // Opfilter calls this when it loads data that cannot be verified. The GUI
    // must present the issue to the user and call approveSignatureIssue or
    // rejectSignatureIssue.
    func signatureIssueDetected(_ issue: SignatureIssueNotification)
    // Opfilter pushes a cumulative metrics snapshot once per second so the GUI
    // can compute per-second rates and render a live throughput graph.
    func metricsUpdated(_ snapshot: PipelineMetricsSnapshot)
    // Opfilter pushes each new CEL shadow mismatch, and the current list of CEL
    // compile failures when it changes, only to clients that called
    // beginCELShadowStream (ADR-A11).
    func celShadowMismatchRecorded(_ mismatch: CELShadowMismatch)
    func celShadowCompileFailuresUpdated(_ failures: [CELShadowCompileFailure])
    // Opfilter pushes the CEL rule list state when it changes, only to clients
    // that called beginCELRuleStream (ADR-A11).
    func celRulesUpdated(_ state: CELRuleListState)
    // Opfilter calls this when a tamper attempt against the opfilter process is denied.
    func tamperAttemptDenied(_ event: TamperAttemptEvent)
    // Opfilter pushes the complete list of active jailed processes after a process
    // enters or leaves the jail. Opfilter coalesces a burst of changes into one push,
    // and sends it only to clients that called beginActiveJailedProcessStream (ADR-A11).
    func activeJailedProcessesUpdated(_ processes: [RunningProcessInfo])
    // Opfilter pushes false when a client connects before initialisation completes,
    // and true once the initial policy snapshot has been delivered.
    func serviceReady(_ isReady: Bool)
    // Opfilter pushes the current bundle updater signatures on connect and
    // whenever the list changes.
    func bundleUpdaterSignaturesUpdated(_ signaturesData: NSData)
    // Opfilter pushes the JSON-encoded DisabledBaselineAllowlist on connect
    // and whenever the managed or the user list changes.
    func disabledBaselineAllowlistUpdated(_ disabledData: NSData)
    // Opfilter pushes the JSON-encoded AuditLogPrivacySetting on connect and
    // whenever the managed or the user value changes.
    func auditLogPrivacyUpdated(_ settingData: NSData)
    // Opfilter pushes the JSON-encoded AuditLogAllowDecisionsSetting on connect
    // and whenever the managed or the user value changes.
    func auditLogAllowDecisionsUpdated(_ settingData: NSData)
    // Opfilter pushes the JSON-encoded MCPQuietListToolsAccess on connect and
    // whenever it changes. The GUI MCP server lists and runs the quiet list
    // tools only when the value is enabled.
    func mcpQuietListToolsAccessUpdated(_ accessData: NSData)
    /// Opfilter calls this to request a Touch ID authorization decision from
    /// the GUI. The GUI must respond with `true` (allow and open a session)
    /// or `false` (deny) within `remainingSeconds`, otherwise opfilter fails
    /// closed when the ES deadline elapses.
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
    )
}
