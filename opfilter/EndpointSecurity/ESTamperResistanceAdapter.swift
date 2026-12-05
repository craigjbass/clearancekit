//
//  ESTamperResistanceAdapter.swift
//  opfilter
//
//  Subscribes to ES_EVENT_TYPE_AUTH_PROC_SUSPEND_RESUME and
//  ES_EVENT_TYPE_AUTH_SIGNAL, denying both when the target is the opfilter
//  process itself. All other targets are allowed and cached.
//
//  Responding inline in the ES callback (no async dispatch) minimises the
//  window between event delivery and response for tamper events.
//

import EndpointSecurity
import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "tamper-resistance")

private func isTrustedBySignature(_ process: UnsafeMutablePointer<es_process_t>) -> Bool {
    let p = process.pointee
    let signingID = esString(p.signing_id)
    if p.is_platform_binary && signingID == "com.apple.xpc.launchd" { return true }
    let teamID = esString(p.team_id)
    if teamID == XPCConstants.teamID && signingID == XPCConstants.serviceName { return true }
    return false
}

private func esString(_ token: es_string_token_t) -> String {
    guard let data = token.data else { return "" }
    return String(bytes: Data(bytes: data, count: token.length), encoding: .utf8) ?? ""
}

final class ESTamperResistanceAdapter {
    private let onTamperDenied: (TamperAttemptEvent) -> Void
    private let ownPID: pid_t
    private let ownParentPID: pid_t
    private let esAPI: any EndpointSecurityAPI
    private var client: OpaquePointer?

    init(
        ownPID: pid_t = getpid(),
        ownParentPID: pid_t = getppid(),
        esAPI: any EndpointSecurityAPI,
        onTamperDenied: @escaping (TamperAttemptEvent) -> Void
    ) {
        self.onTamperDenied = onTamperDenied
        self.ownPID = ownPID
        self.ownParentPID = ownParentPID
        self.esAPI = esAPI
    }

    func start() {
        let ownPID = self.ownPID
        let ownParentPID = self.ownParentPID
        let esAPI = self.esAPI
        let onTamperDenied = self.onTamperDenied

        let (newClient, result) = esAPI.newClient { esClient, message in
            esAPI.retainMessage(message)

            guard let kind = ESTamperEventKind(eventType: message.pointee.event_type) else {
                fatalError("ESTamperResistanceAdapter: received unsubscribed event type \(message.pointee.event_type.rawValue)")
            }
            let targetPID: pid_t
            switch kind {
            case .suspendResume:
                guard let target = message.pointee.event.proc_suspend_resume.target else {
                    checkResponse(esAPI.respondAuthResult(esClient, message, ES_AUTH_RESULT_ALLOW, false), client: .tamperResistance)
                    esAPI.releaseMessage(message)
                    return
                }
                targetPID = pid_t(target.pointee.audit_token.val.5)
            case .signal:
                targetPID = pid_t(message.pointee.event.signal.target.pointee.audit_token.val.5)
            }

            guard targetPID == ownPID else {
                checkResponse(esAPI.respondAuthResult(esClient, message, ES_AUTH_RESULT_ALLOW, true), client: .tamperResistance)
                esAPI.releaseMessage(message)
                return
            }

            let sourceProcess = message.pointee.process
            let sourceToken = sourceProcess.pointee.audit_token
            let sourcePID = pid_t(sourceToken.val.5)

            let eventTypeName = kind.logName

            if sourcePID == ownPID || sourcePID == ownParentPID {
                if isTrustedBySignature(sourceProcess) {
                    checkResponse(esAPI.respondAuthResult(esClient, message, ES_AUTH_RESULT_ALLOW, true), client: .tamperResistance)
                } else {
                    let sourcePIDVersion = sourceToken.val.6
                    let signingID = esString(sourceProcess.pointee.signing_id)
                    let teamID = resolvedTeamID(rawTeamID: esString(sourceProcess.pointee.team_id), platformStatus: PlatformBinaryStatus(isPlatformBinary: sourceProcess.pointee.is_platform_binary))
                    logger.fault("Blocking spoofed expected source (event: \(message.pointee.event_type.rawValue, privacy: .public), PID \(sourcePID, privacy: .public) version \(sourcePIDVersion, privacy: .public), signingID: \(signingID, privacy: .public), teamID: \(teamID, privacy: .public))")
                    checkResponse(esAPI.respondAuthResult(esClient, message, ES_AUTH_RESULT_DENY, false), client: .tamperResistance)
                    onTamperDenied(TamperAttemptEvent(
                        sourcePID: sourcePID,
                        sourcePIDVersion: UInt32(sourcePIDVersion),
                        teamID: teamID,
                        signingID: signingID,
                        esEventType: eventTypeName
                    ))
                }
            } else {
                let sourcePIDVersion = sourceToken.val.6
                let signingID = esString(sourceProcess.pointee.signing_id)
                let teamID = resolvedTeamID(rawTeamID: esString(sourceProcess.pointee.team_id), platformStatus: PlatformBinaryStatus(isPlatformBinary: sourceProcess.pointee.is_platform_binary))
                logger.fault("Preventing tamper attempt against opfilter (event: \(message.pointee.event_type.rawValue, privacy: .public), from PID \(sourcePID, privacy: .public) version \(sourcePIDVersion, privacy: .public), signingID: \(signingID, privacy: .public), teamID: \(teamID, privacy: .public))")
                checkResponse(esAPI.respondAuthResult(esClient, message, ES_AUTH_RESULT_DENY, false), client: .tamperResistance)
                onTamperDenied(TamperAttemptEvent(
                    sourcePID: sourcePID,
                    sourcePIDVersion: UInt32(sourcePIDVersion),
                    teamID: teamID,
                    signingID: signingID,
                    esEventType: eventTypeName
                ))
            }
            esAPI.releaseMessage(message)
        }

        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let newClient else {
            logger.fault("ESTamperResistanceAdapter: failed to create ES client (\(result.rawValue, privacy: .public))")
            exit(EXIT_FAILURE)
        }

        client = newClient

        guard esAPI.subscribe(newClient, to: ESTamperEventKind.subscribedEventTypes) == ES_RETURN_SUCCESS else {
            logger.fault("ESTamperResistanceAdapter: failed to subscribe to ES events")
            exit(EXIT_FAILURE)
        }
    }
}
