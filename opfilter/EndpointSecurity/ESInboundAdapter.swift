//
//  ESInboundAdapter.swift
//  opfilter
//

import Foundation
import EndpointSecurity
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "es-adapter")


final class ESInboundAdapter {
    static let xprotectPath = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS"

    private static let deferredExpansionRefreshDelay: DispatchTimeInterval = .seconds(5)

    private let interactor: FAAFilterInteractor
    private let esAdapterQueue: DispatchQueue
    private let pathMuteController: PathMuteController
    private var client: OpaquePointer?

    // Listing a wildcard directory makes opfilter itself generate AUTH_READDIR
    // events, which esAdapterQueue answers. The listing runs on its own queue so
    // it never blocks esAdapterQueue or the caller of updatePolicy.
    init(
        interactor: FAAFilterInteractor,
        esAdapterQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.es-adapter", qos: .userInteractive, autoreleaseFrequency: .never),
        expansionRefreshQueue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.mute-expansion", qos: .userInitiated)
    ) {
        self.interactor = interactor
        self.esAdapterQueue = esAdapterQueue
        self.pathMuteController = PathMuteController(
            esAPI: LiveEndpointSecurityAPI(),
            permanentSelection: Self.permanentMuteSelection,
            listDirectory: listDirectoryEntries,
            scheduleRefresh: { expansionRefreshQueue.async(execute: $0) },
            scheduleDeferredRefresh: { expansionRefreshQueue.asyncAfter(deadline: .now() + Self.deferredExpansionRefreshDelay, execute: $0) }
        )
    }

    // "/" for NOTIFY_EXEC keeps the process tree complete while file events stay
    // limited to protected paths. Bundle protection prefixes and the XProtect path
    // always generate events, whatever the policy.
    private static var permanentMuteSelection: MuteSelection {
        let bundleSelection = BundlePath.protectedPrefixes.reduce(into: MuteSelection()) { selection, prefix in
            selection[MuteTarget(path: prefix, kind: .prefix)] = MutedEventTypes.policyFileEvents
        }
        return merged([
            [MuteTarget(path: "/", kind: .prefix): MutedEventTypes.processExecution],
            [MuteTarget(path: xprotectPath, kind: .prefix): MutedEventTypes.xprotectEvents],
            bundleSelection,
        ])
    }

    func start(initialRules: [FAARule], onXProtectChanged: @escaping () -> Void) {
        let interactor = self.interactor
        let esAdapterQueue = self.esAdapterQueue
        let pathMuteController = self.pathMuteController
        let res = es_new_client(&client) { (esClient, message) in
            let correlationID = UUID()
            Self.recordNamespaceChange(from: message, in: pathMuteController)

            switch message.pointee.event_type {
            case ES_EVENT_TYPE_AUTH_MOUNT:
                es_respond_auth_result(esClient, message, ES_AUTH_RESULT_ALLOW, false)
            case ES_EVENT_TYPE_NOTIFY_MOUNT:
                pathMuteController.requestDeferredRefresh()
            case ES_EVENT_TYPE_NOTIFY_WRITE:
                let isXProtect = Self.isXProtectEvent(message)
                esAdapterQueue.async {
                    guard isXProtect else { return }
                    onXProtectChanged()
                }
            case ES_EVENT_TYPE_NOTIFY_EXEC:
                let previousToken = message.pointee.process.pointee.audit_token
                let previousImage = ProcessIdentity(pid: pid_t(previousToken.val.5), pidVersion: previousToken.val.7)
                let newImage = processRecord(from: message.pointee.event.exec.target)
                esAdapterQueue.async { interactor.handleExec(previousImage: previousImage, newImage: newImage) }
            case ES_EVENT_TYPE_NOTIFY_FORK:
                let child = processRecord(from: message.pointee.event.fork.child)
                esAdapterQueue.async { interactor.handleFork(child: child) }
            case ES_EVENT_TYPE_NOTIFY_EXIT:
                let token = message.pointee.process.pointee.audit_token
                let identity = ProcessIdentity(pid: pid_t(token.val.5), pidVersion: token.val.7)
                esAdapterQueue.async { interactor.handleExit(identity: identity) }
            case ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK:
                es_retain_message(message)
                esAdapterQueue.async {
                    guard !Self.isXProtectEvent(message) else {
                        es_respond_auth_result(esClient, message, ES_AUTH_RESULT_ALLOW, false)
                        es_release_message(message)
                        onXProtectChanged()
                        return
                    }
                    Self.dispatchFileAuth(from: message, esClient: esClient, interactor: interactor, correlationID: correlationID)
                }
            case ES_EVENT_TYPE_AUTH_OPEN where message.pointee.event.open.file.pointee.path.data == nil:
                es_retain_message(message)
                esAdapterQueue.async {
                    logger.error("Path invariant not met. Got nil path.")
                    es_respond_flags_result(esClient, message, UInt32(message.pointee.event.open.fflag), false)
                    es_release_message(message)
                }
            case ES_EVENT_TYPE_AUTH_OPEN,
                 ES_EVENT_TYPE_AUTH_LINK,
                 ES_EVENT_TYPE_AUTH_CREATE,
                 ES_EVENT_TYPE_AUTH_TRUNCATE,
                 ES_EVENT_TYPE_AUTH_COPYFILE,
                 ES_EVENT_TYPE_AUTH_READDIR,
                 ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
                 ES_EVENT_TYPE_AUTH_CLONE:
                es_retain_message(message)
                esAdapterQueue.async {
                    Self.dispatchFileAuth(from: message, esClient: esClient, interactor: interactor, correlationID: correlationID)
                }
            default:
                fatalError("ESInboundAdapter: received unsubscribed event type \(message.pointee.event_type.rawValue)")
            }
        }

        guard res == ES_NEW_CLIENT_RESULT_SUCCESS else {
            logger.fault("Failed to create ES client: \(res.rawValue)")
            exit(EXIT_FAILURE)
        }

        // Invert target-path muting so only muted targets generate events.
        // The path mute controller then mutes the expanded protected paths of
        // the active policy, so the kernel delivers events only for those files.
        guard es_unmute_all_target_paths(client!) == ES_RETURN_SUCCESS,
              es_invert_muting(client!, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else {
            logger.fault("Failed to invert target-path muting — muting the protected paths would stop their events")
            exit(EXIT_FAILURE)
        }
        pathMuteController.start(client: client!, rules: initialRules)

        let eventTypes: [es_event_type_t] = [
            ES_EVENT_TYPE_AUTH_OPEN,
            ES_EVENT_TYPE_AUTH_RENAME,
            ES_EVENT_TYPE_AUTH_UNLINK,
            ES_EVENT_TYPE_AUTH_LINK,
            ES_EVENT_TYPE_AUTH_CREATE,
            ES_EVENT_TYPE_AUTH_TRUNCATE,
            ES_EVENT_TYPE_AUTH_COPYFILE,
            ES_EVENT_TYPE_AUTH_READDIR,
            ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
            ES_EVENT_TYPE_AUTH_CLONE,
            ES_EVENT_TYPE_NOTIFY_FORK,
            ES_EVENT_TYPE_NOTIFY_EXEC,
            ES_EVENT_TYPE_NOTIFY_EXIT,
            ES_EVENT_TYPE_NOTIFY_WRITE,
            ES_EVENT_TYPE_AUTH_MOUNT,
            ES_EVENT_TYPE_NOTIFY_MOUNT,
        ]
        guard es_subscribe(client!, eventTypes, UInt32(eventTypes.count)) == ES_RETURN_SUCCESS else {
            logger.fault("Failed to subscribe to ES events")
            exit(EXIT_FAILURE)
        }
    }

    /// Applies an updated policy: updates the muted targets, updates the
    /// interactor's rule set, then clears the ES authorization cache.
    /// The clear comes last: an event evaluated with the old rules before the
    /// update would otherwise leave its cacheable allow in the cache.
    func updatePolicy(_ rules: [FAARule]) {
        guard let client else { return }
        pathMuteController.updatePolicy(rules)
        interactor.updatePolicy(rules)
        es_clear_cache(client)
    }

    /// Temporarily widens monitoring to deliver events for paths with no policy rules.
    /// Pass `["/Users"]` to begin and `[]` to end.
    func setDiscoveryPaths(_ paths: [String]) {
        guard let client else { return }
        pathMuteController.setDiscoveryPaths(paths)
        es_clear_cache(client)
    }

    func clearCache() {
        guard let client else { return }
        es_clear_cache(client)
    }

    // A new entry in a wildcard directory is muted here, on the ES thread, before
    // the event is answered. The new subtree is then covered before the operation
    // completes. A mount point is treated as a new entry because its contents
    // appear without namespace events.
    private static func recordNamespaceChange(from message: UnsafePointer<es_message_t>, in pathMuteController: PathMuteController) {
        guard let path = newEntryPath(of: message) else { return }
        let outcome = pathMuteController.recordNamespaceChange(at: path)
        guard outcome == .expansionsAdded else { return }
        pathMuteController.requestDeferredRefresh()
    }

    private static func newEntryPath(of message: UnsafePointer<es_message_t>) -> String? {
        let event = message.pointee.event
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_AUTH_CREATE: return createEventPath(from: event.create)
        case ES_EVENT_TYPE_AUTH_RENAME: return renameDestinationPath(from: event.rename)
        case ES_EVENT_TYPE_AUTH_LINK: return linkDestinationPath(from: event.link)
        case ES_EVENT_TYPE_AUTH_CLONE: return cloneDestinationPath(from: event.clone)
        case ES_EVENT_TYPE_AUTH_COPYFILE: return copyfileDestinationPath(from: event.copyfile)
        case ES_EVENT_TYPE_AUTH_MOUNT: return mountPointPath(of: event.mount.statfs)
        case ES_EVENT_TYPE_NOTIFY_MOUNT: return mountPointPath(of: event.mount.statfs)
        default: return nil
        }
    }

    private static func mountPointPath(of fileSystem: UnsafeMutablePointer<statfs>) -> String {
        withUnsafePointer(to: fileSystem.pointee.f_mntonname) { namePointer in
            namePointer.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: fileSystem.pointee.f_mntonname)) {
                String(cString: $0)
            }
        }
    }

    private static func isXProtectEvent(_ message: UnsafePointer<es_message_t>) -> Bool {
        let token: es_string_token_t
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_WRITE:
            token = message.pointee.event.write.target.pointee.path
        case ES_EVENT_TYPE_AUTH_RENAME:
            token = message.pointee.event.rename.source.pointee.path
        case ES_EVENT_TYPE_AUTH_UNLINK:
            token = message.pointee.event.unlink.target.pointee.path
        default:
            return false
        }
        return string(from: token).hasPrefix(xprotectPath)
    }

    private static func dispatchFileAuth(from message: UnsafePointer<es_message_t>, esClient: OpaquePointer, interactor: FAAFilterInteractor, correlationID: UUID) {
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            interactor.handleFileAuth(openFileEvent(from: message, esClient: esClient, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_RENAME:
            let path = string(from: message.pointee.event.rename.source.pointee.path)
            let secondaryPath = renameDestinationPath(from: message.pointee.event.rename)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .rename, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_UNLINK:
            let path = string(from: message.pointee.event.unlink.target.pointee.path)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .unlink, accessKind: .write, path: path, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_LINK:
            let path = string(from: message.pointee.event.link.source.pointee.path)
            let secondaryPath = linkDestinationPath(from: message.pointee.event.link)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .link, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_CREATE:
            let path = createEventPath(from: message.pointee.event.create)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .create, accessKind: .write, path: path, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_TRUNCATE:
            let path = string(from: message.pointee.event.truncate.target.pointee.path)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .truncate, accessKind: .write, path: path, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_COPYFILE:
            let path = string(from: message.pointee.event.copyfile.source.pointee.path)
            let secondaryPath = copyfileDestinationPath(from: message.pointee.event.copyfile)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .copyfile, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_READDIR:
            let path = string(from: message.pointee.event.readdir.target.pointee.path)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .readdir, accessKind: .read, path: path, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            let path = string(from: message.pointee.event.exchangedata.file1.pointee.path)
            let secondaryPath = string(from: message.pointee.event.exchangedata.file2.pointee.path)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .exchangedata, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID))
        case ES_EVENT_TYPE_AUTH_CLONE:
            let path = string(from: message.pointee.event.clone.source.pointee.path)
            let secondaryPath = cloneDestinationPath(from: message.pointee.event.clone)
            interactor.handleFileAuth(fileAuthEvent(from: message, esClient: esClient, operation: .clone, accessKind: .write, path: path, secondaryPath: secondaryPath, correlationID: correlationID))
        default:
            fatalError("Received unsubscribed ES event type: \(message.pointee.event_type.rawValue)")
        }
    }

    static func openFileEvent(from message: UnsafePointer<es_message_t>, esClient: OpaquePointer, correlationID: UUID = UUID()) -> FileAuthEvent {
        let path = string(from: message.pointee.event.open.file.pointee.path)
        let kind = accessKind(forOpenFlags: Int32(message.pointee.event.open.fflag))
        let respond: @Sendable (_ allowed: Bool, _ cache: Bool) -> Void = { allowed, cache in
            es_respond_flags_result(esClient, message, allowed ? UInt32.max : 0, cache)
            es_release_message(message)
        }
        return fileAuthEvent(from: message, esClient: esClient, operation: .open, accessKind: kind, path: path, secondaryPath: nil, correlationID: correlationID, respond: respond)
    }

    static func fileAuthEvent(
        from message: UnsafePointer<es_message_t>,
        esClient: OpaquePointer,
        operation: FileOperation,
        accessKind: AccessKind,
        path: String,
        secondaryPath: String? = nil,
        correlationID: UUID = UUID()
    ) -> FileAuthEvent {
        let respond: @Sendable (_ allowed: Bool, _ cache: Bool) -> Void = { allowed, cache in
            es_respond_auth_result(esClient, message, allowed ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, cache)
            es_release_message(message)
        }
        return fileAuthEvent(from: message, esClient: esClient, operation: operation, accessKind: accessKind, path: path, secondaryPath: secondaryPath, correlationID: correlationID, respond: respond)
    }

    private static func fileAuthEvent(
        from message: UnsafePointer<es_message_t>,
        esClient: OpaquePointer,
        operation: FileOperation,
        accessKind: AccessKind,
        path: String,
        secondaryPath: String?,
        correlationID: UUID,
        respond: @escaping @Sendable (_ allowed: Bool, _ cache: Bool) -> Void
    ) -> FileAuthEvent {
        let process = message.pointee.process.pointee
        let ttyPath: String? = process.tty.map { string(from: $0.pointee.path) }.flatMap { $0.isEmpty ? nil : $0 }
        let processIdentity = ProcessIdentity(
            pid: pid_t(bitPattern: process.audit_token.val.5),
            pidVersion: process.audit_token.val.7
        )
        let signingID = string(from: process.signing_id)
        let rawTeamID = string(from: process.team_id)
        let teamID = resolvedTeamID(rawTeamID: rawTeamID, platformStatus: PlatformBinaryStatus(isPlatformBinary: process.is_platform_binary))
        return FileAuthEvent(
            correlationID: correlationID,
            operation: operation,
            accessKind: accessKind,
            path: path,
            secondaryPath: secondaryPath,
            movedEntryKind: movedEntryKind(of: message),
            processIdentity: processIdentity,
            responsibleIdentity: ProcessIdentity(
                pid: pid_t(bitPattern: process.responsible_audit_token.val.5),
                pidVersion: process.responsible_audit_token.val.7
            ),
            processID: processIdentity.pid,
            parentPID: pid_t(bitPattern: process.parent_audit_token.val.5),
            parentPIDVersion: process.parent_audit_token.val.7,
            processPath: string(from: process.executable.pointee.path),
            teamID: teamID,
            signingID: signingID,
            uid: uid_t(process.audit_token.val.1),
            gid: gid_t(process.audit_token.val.2),
            ttyPath: ttyPath,
            deadline: message.pointee.deadline,
            respond: respond
        )
    }

    static func renameDestinationPath(from event: es_event_rename_t) -> String {
        switch event.destination_type {
        case ES_DESTINATION_TYPE_EXISTING_FILE:
            return string(from: event.destination.existing_file.pointee.path)
        case ES_DESTINATION_TYPE_NEW_PATH:
            let dir = string(from: event.destination.new_path.dir.pointee.path)
            let filename = string(from: event.destination.new_path.filename)
            return "\(dir)/\(filename)"
        default:
            return ""
        }
    }

    private static func movedEntryKind(of message: UnsafePointer<es_message_t>) -> MovedEntryKind {
        MovedEntryKind(fileModes: movedEntryFileModes(of: message))
    }

    private static func movedEntryFileModes(of message: UnsafePointer<es_message_t>) -> [mode_t] {
        let event = message.pointee.event
        switch message.pointee.event_type {
        case ES_EVENT_TYPE_AUTH_RENAME:
            return [event.rename.source.pointee.stat.st_mode] + renameExistingDestinationFileModes(from: event.rename)
        case ES_EVENT_TYPE_AUTH_CLONE:
            return [event.clone.source.pointee.stat.st_mode]
        case ES_EVENT_TYPE_AUTH_COPYFILE:
            return [event.copyfile.source.pointee.stat.st_mode] + copyfileExistingTargetFileModes(from: event.copyfile)
        default:
            return []
        }
    }

    // RENAME_SWAP exchanges the source with an existing destination, so a
    // directory at either end moves.
    private static func renameExistingDestinationFileModes(from event: es_event_rename_t) -> [mode_t] {
        guard event.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE else { return [] }
        return [event.destination.existing_file.pointee.stat.st_mode]
    }

    private static func copyfileExistingTargetFileModes(from event: es_event_copyfile_t) -> [mode_t] {
        guard let targetFile = event.target_file else { return [] }
        return [targetFile.pointee.stat.st_mode]
    }

    static func linkDestinationPath(from event: es_event_link_t) -> String {
        let dir = string(from: event.target_dir.pointee.path)
        let filename = string(from: event.target_filename)
        return "\(dir)/\(filename)"
    }

    static func copyfileDestinationPath(from event: es_event_copyfile_t) -> String {
        let dir = string(from: event.target_dir.pointee.path)
        let filename = string(from: event.target_name)
        return "\(dir)/\(filename)"
    }

    static func cloneDestinationPath(from event: es_event_clone_t) -> String {
        let dir = string(from: event.target_dir.pointee.path)
        let filename = string(from: event.target_name)
        return "\(dir)/\(filename)"
    }

    static func createEventPath(from event: es_event_create_t) -> String {
        switch event.destination_type {
        case ES_DESTINATION_TYPE_EXISTING_FILE:
            return string(from: event.destination.existing_file.pointee.path)
        case ES_DESTINATION_TYPE_NEW_PATH:
            let dir = string(from: event.destination.new_path.dir.pointee.path)
            let filename = string(from: event.destination.new_path.filename)
            return "\(dir)/\(filename)"
        default:
            return ""
        }
    }

    static func string(from esString: es_string_token_t) -> String {
        guard let data = esString.data else { return "" }
        return String(bytes: Data(bytes: data, count: esString.length), encoding: .utf8) ?? ""
    }
}
