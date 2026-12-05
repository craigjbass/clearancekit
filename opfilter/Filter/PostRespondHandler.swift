//
//  PostRespondHandler.swift
//  opfilter
//

import Foundation

final class PostRespondHandler: @unchecked Sendable {
    private static let ttyDenialDebounceInterval: TimeInterval = 2

    var onEvent: ((FolderOpenEvent) -> Void)?

    private let postRespondQueue: DispatchQueue
    private let quietListProvider: @Sendable () -> [QuietListEntry]
    private let auditLogger: AuditLogger
    private let auditLogSensitiveFieldsProvider: @Sendable () -> AuditLogSensitiveFields
    private let ttyNotifier = TTYNotifier()
    private var ttyDenialThrottle = TTYDenialThrottle(debounceInterval: PostRespondHandler.ttyDenialDebounceInterval)

    init(
        quietListProvider: @escaping @Sendable () -> [QuietListEntry],
        auditLogger: AuditLogger,
        auditLogSensitiveFieldsProvider: @escaping @Sendable () -> AuditLogSensitiveFields,
        postRespondQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.post-respond", qos: .background)
    ) {
        self.quietListProvider = quietListProvider
        self.auditLogger = auditLogger
        self.auditLogSensitiveFieldsProvider = auditLogSensitiveFieldsProvider
        self.postRespondQueue = postRespondQueue
    }

    func postRespond(fileEvent: FileAuthEvent, decision: PolicyDecision, ancestors: [AncestorInfo], dwellNanoseconds: UInt64) {
        postRespondQueue.async { [self] in
            let allowed = decision.isAllowed

            let auditEntry = auditLogger.entry(decision, for: fileEvent, ancestors: ancestors, dwellNanoseconds: dwellNanoseconds, operationID: fileEvent.correlationID)
            auditLogger.log(auditEntry, sensitiveFields: auditLogSensitiveFieldsProvider())

            if !allowed {
                writeTTYDenial(for: fileEvent)
            }

            let responsibleProcess = responsibleProcessFacts(of: decision)
            let folderOpenEvent = FolderOpenEvent(
                operation: fileEvent.operation.rawValue,
                path: fileEvent.path,
                secondaryPath: fileEvent.secondaryPath,
                timestamp: Date(),
                processID: fileEvent.processID,
                processPath: fileEvent.processPath,
                teamID: fileEvent.teamID,
                signingID: fileEvent.signingID,
                uid: UInt32(fileEvent.uid),
                accessAllowed: allowed,
                decisionReason: decision.reason,
                ancestors: ancestors,
                matchedRuleID: decision.matchedRuleID,
                jailedRuleID: decision.jailedRuleID,
                responsibleProcessPath: responsibleProcess?.processPath,
                responsibleSigningID: responsibleProcess?.signingID,
                responsibleTeamID: responsibleProcess?.teamID,
                notificationPolicy: resolveNotificationPolicy(for: fileEvent, decision: decision),
                eventID: fileEvent.correlationID
            )
            onEvent?(folderOpenEvent)
        }
    }

    private func writeTTYDenial(for fileEvent: FileAuthEvent) {
        switch ttyDenialThrottle.evaluate(process: fileEvent.processIdentity, path: fileEvent.path, at: Date()) {
        case .write:
            ttyNotifier.writeDenial(path: fileEvent.path, ttyPath: fileEvent.ttyPath)
        case .suppress:
            return
        }
    }

    private func resolveNotificationPolicy(for fileEvent: FileAuthEvent, decision: PolicyDecision) -> NotificationPolicy {
        guard !decision.isAllowed else { return .notify }
        let notifiedProcess = notifiedProcessFacts(for: fileEvent, decision: decision)
        return notificationPolicy(
            processPath: notifiedProcess.processPath,
            signingID: notifiedProcess.signingID,
            teamID: notifiedProcess.teamID,
            quietList: quietListProvider()
        )
    }

    private func responsibleProcessFacts(of decision: PolicyDecision) -> ProcessFacts? {
        switch decision.checkedProcess {
        case .responsible(let facts): return facts
        case .itself, .unknownResponsible: return nil
        }
    }

    private func notifiedProcessFacts(for fileEvent: FileAuthEvent, decision: PolicyDecision) -> ProcessFacts {
        switch decision.checkedProcess {
        case .responsible(let facts):
            return facts
        case .itself, .unknownResponsible:
            return ProcessFacts(processPath: fileEvent.processPath, teamID: fileEvent.teamID, signingID: fileEvent.signingID)
        }
    }
}
