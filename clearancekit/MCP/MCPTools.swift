//
//  MCPTools.swift
//  clearancekit
//

import Foundation
import LocalAuthentication
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit", category: "mcp-tools")

// MARK: - MCPDispatcher

typealias MCPSessionCommit = @MainActor @Sendable () -> Void

struct MCPDispatchOutcome {
    /// Response to write back to the client.
    let response: MCPResponse
    /// New session ID assigned to the connection on a successful `initialize`.
    /// The session is not yet visible in the UI — the connection holds the
    /// returned `pendingCommit` until the client confirms the handshake by
    /// sending `notifications/initialized`.
    let newSessionID: UUID?
    /// Commit closure issued on `initialize`. Stored on the connection and run
    /// only when `runPendingCommit` is true on a later call (i.e. the client
    /// completed the handshake).
    let pendingCommit: MCPSessionCommit?
    /// Set to true on `notifications/initialized` when there is a pending
    /// commit to run.
    let runPendingCommit: Bool
}

struct MCPDispatcher {
    let sessionStore: MCPSessionStore
    private let policyStore: PolicyStore
    private let quietListStore: QuietListStore
    private let quietListToolsStore: MCPQuietListToolsStore
    private let xpcClient: XPCClient

    init(
        sessionStore: MCPSessionStore,
        policyStore: PolicyStore,
        quietListStore: QuietListStore,
        quietListToolsStore: MCPQuietListToolsStore,
        xpcClient: XPCClient
    ) {
        self.sessionStore = sessionStore
        self.policyStore = policyStore
        self.quietListStore = quietListStore
        self.quietListToolsStore = quietListToolsStore
        self.xpcClient = xpcClient
    }

    @MainActor
    func dispatch(
        _ request: MCPRequest,
        sessionID: UUID?,
        hasPendingCommit: Bool,
        isStillConnected: @escaping @Sendable () -> Bool,
        closeFn: @escaping @Sendable () -> Void
    ) async -> MCPDispatchOutcome {
        switch request.method {
        case "initialize":
            return await handleInitialize(request, isStillConnected: isStillConnected, closeFn: closeFn)

        case "notifications/initialized":
            // Handshake confirmation. The session must already have been issued
            // (sessionID set) by a prior `initialize`. Either the session was
            // already committed (re-sent notification) or there is a pending
            // commit waiting to be run.
            guard sessionID != nil else {
                return MCPDispatchOutcome(
                    response: unauthorizedResponse(id: request.id),
                    newSessionID: nil,
                    pendingCommit: nil,
                    runPendingCommit: false
                )
            }
            return MCPDispatchOutcome(
                response: MCPResponse(result: .null, id: request.id),
                newSessionID: nil,
                pendingCommit: nil,
                runPendingCommit: hasPendingCommit
            )

        case "tools/list":
            guard let id = sessionID, sessionStore.isValid(id) else {
                return MCPDispatchOutcome(
                    response: unauthorizedResponse(id: request.id),
                    newSessionID: nil,
                    pendingCommit: nil,
                    runPendingCommit: false
                )
            }
            return MCPDispatchOutcome(
                response: MCPResponse(result: .object(["tools": .array(toolDefinitions)]), id: request.id),
                newSessionID: nil,
                pendingCommit: nil,
                runPendingCommit: false
            )

        case "tools/call":
            guard let id = sessionID, sessionStore.isValid(id) else {
                return MCPDispatchOutcome(
                    response: unauthorizedResponse(id: request.id),
                    newSessionID: nil,
                    pendingCommit: nil,
                    runPendingCommit: false
                )
            }
            guard let name = request.params?["name"]?.stringValue else {
                return MCPDispatchOutcome(
                    response: MCPResponse(error: MCPRPCError(code: -32602, message: "Missing tool name"), id: request.id),
                    newSessionID: nil,
                    pendingCommit: nil,
                    runPendingCommit: false
                )
            }
            let arguments: MCPArguments
            switch MCPArguments.resolve(params: request.params) {
            case .arguments(let resolved):
                arguments = resolved
            case .notAnObject(let received):
                return MCPDispatchOutcome(
                    response: MCPResponse(error: MCPRPCError(code: -32602, message: "Invalid params: arguments must be an object, got \(received)"), id: request.id),
                    newSessionID: nil,
                    pendingCommit: nil,
                    runPendingCommit: false
                )
            }
            let response = await callTool(name: name, arguments: arguments, sessionID: id, requestID: request.id)
            return MCPDispatchOutcome(
                response: response,
                newSessionID: nil,
                pendingCommit: nil,
                runPendingCommit: false
            )

        default:
            return MCPDispatchOutcome(
                response: MCPResponse(error: MCPRPCError(code: -32601, message: "Method not found: \(request.method)"), id: request.id),
                newSessionID: nil,
                pendingCommit: nil,
                runPendingCommit: false
            )
        }
    }

    // MARK: - Initialize

    @MainActor
    private func handleInitialize(
        _ request: MCPRequest,
        isStillConnected: @escaping @Sendable () -> Bool,
        closeFn: @escaping @Sendable () -> Void
    ) async -> MCPDispatchOutcome {
        let client: MCPClientInfo
        switch MCPClientInfo.resolve(params: request.params) {
        case .client(let resolved):
            client = resolved
        case .missing(let field):
            return MCPDispatchOutcome(
                response: MCPResponse(error: MCPRPCError(code: -32602, message: "Invalid params: clientInfo.\(field.rawValue) is required"), id: request.id),
                newSessionID: nil,
                pendingCommit: nil,
                runPendingCommit: false
            )
        }

        do {
            let sessionID = try await sessionStore.issueSession(
                clientName: client.name,
                isStillConnected: isStillConnected
            )
            let commit: MCPSessionCommit = {
                sessionStore.commitSession(
                    id: sessionID,
                    clientName: client.name,
                    clientVersion: client.version,
                    closeFn: closeFn
                )
            }
            return MCPDispatchOutcome(
                response: MCPResponse(result: initializeResult, id: request.id),
                newSessionID: sessionID,
                pendingCommit: commit,
                runPendingCommit: false
            )
        } catch MCPSessionError.connectionClosedDuringAuthentication {
            return initializeRefused(request, message: "Authentication failed: the connection closed before authentication completed.")
        } catch let error as LAError {
            logger.info("MCPDispatcher: initialize authentication refused, LAError code \(error.code.rawValue, privacy: .public)")
            return initializeRefused(request, message: "Authentication failed: the user did not allow the connection.")
        } catch {
            logger.error("MCPDispatcher: initialize failed with an unexpected error: \(String(describing: error), privacy: .private)")
            return initializeRefused(request, message: "Authentication failed.")
        }
    }

    private func initializeRefused(_ request: MCPRequest, message: String) -> MCPDispatchOutcome {
        MCPDispatchOutcome(
            response: MCPResponse(error: MCPRPCError(code: -32600, message: message), id: request.id),
            newSessionID: nil,
            pendingCommit: nil,
            runPendingCommit: false
        )
    }

    // MARK: - Tool dispatch

    @MainActor
    private func callTool(
        name: String,
        arguments: MCPArguments,
        sessionID: UUID,
        requestID: JSONValue?
    ) async -> MCPResponse {
        sessionStore.recordToolCall(sessionID: sessionID, tool: name)
        guard let tool = MCPToolName(rawValue: name) else {
            return MCPResponse(error: MCPRPCError(code: -32601, message: "Unknown tool: \(name)"), id: requestID)
        }
        switch tool.availability(quietListTools: quietListToolsStore.access) {
        case .available:
            break
        case .quietListToolsDisabled:
            return MCPResponse(result: MCPToolResult.failure(.quietListToolsDisabled), id: requestID)
        }
        do {
            return MCPResponse(result: try await run(tool, arguments: arguments), id: requestID)
        } catch let failure as MCPToolFailure {
            return MCPResponse(result: MCPToolResult.failure(failure), id: requestID)
        } catch let failure as PolicyServiceError {
            return MCPResponse(result: MCPToolResult.failure(.writeNotSaved(failure)), id: requestID)
        } catch let error as LAError {
            logger.info("MCPDispatcher: \(name, privacy: .public) authentication refused, LAError code \(error.code.rawValue, privacy: .public)")
            return MCPResponse(result: MCPToolResult.failure(.authenticationFailed), id: requestID)
        } catch {
            logger.error("MCPDispatcher: \(name, privacy: .public) failed with an unexpected error: \(String(describing: error), privacy: .private)")
            return MCPResponse(error: MCPRPCError(code: -32603, message: "Internal error"), id: requestID)
        }
    }

    @MainActor
    private func run(_ tool: MCPToolName, arguments: MCPArguments) async throws -> JSONValue {
        switch tool {
        case .listEvents:  return try listEvents(arguments)
        case .listRules:   return listRules()
        case .addRule:     return try await addRule(arguments)
        case .updateRule:  return try await updateRule(arguments)
        case .removeRule:  return try await removeRule(arguments)
        case .listPresets: return listPresets()
        case .listQuietEntries: return listQuietEntries()
        case .addQuietEntry:    return try await addQuietEntry(arguments)
        case .removeQuietEntry: return try await removeQuietEntry(arguments)
        }
    }

    // MARK: - list_events

    @MainActor
    private func listEvents(_ arguments: MCPArguments) throws -> JSONValue {
        let pathPrefix = try arguments.optionalString(.pathPrefix)
        let limit: Int
        switch MCPListLimit.resolve(requested: try arguments.optionalInt(.limit)) {
        case .valid(let resolved):
            limit = resolved
        case .outOfRange(let requested):
            throw MCPToolFailure.limitOutOfRange(requested: requested)
        }

        let allEvents = xpcClient.events
        let events: [FolderOpenEvent]
        if let prefix = pathPrefix {
            events = allEvents.filter { matchesPathPattern($0.path, pattern: prefix) }
        } else {
            events = allEvents
        }

        if events.isEmpty {
            let note = pathPrefix.map { " matching \"\($0)\"" } ?? ""
            return MCPToolResult.text("No events found\(note). Total events in buffer: \(allEvents.count)")
        }

        return MCPToolResult.text(mcpEventSummary(of: events, pathPrefix: pathPrefix, limit: limit))
    }

    // MARK: - list_rules

    @MainActor
    private func listRules() -> JSONValue {
        let store = policyStore
        var lines: [String] = []
        if !store.baselineRules.isEmpty {
            lines.append("=== Baseline Rules (\(store.baselineRules.count)) ===")
            store.baselineRules.forEach { lines.append(formatRule($0)) }
        }
        if !store.managedRules.isEmpty {
            lines.append("\n=== Managed Rules (\(store.managedRules.count)) ===")
            store.managedRules.forEach { lines.append(formatRule($0)) }
        }
        if !store.userRules.isEmpty {
            lines.append("\n=== User Rules (\(store.userRules.count)) ===")
            store.userRules.forEach { lines.append(formatRule($0)) }
        }
        return MCPToolResult.text(lines.isEmpty ? "No rules found." : lines.joined(separator: "\n"))
    }

    // MARK: - add_rule

    @MainActor
    private func addRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let rule = try mcpRuleToAdd(arguments)
        try await policyStore.add(rule)
        var lines = ["Rule added:", "  ID: \(rule.id.uuidString)", "  Path: \(rule.protectedPathPrefix)"]
        if !rule.allowedSignatures.isEmpty { lines.append("  Signatures: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))") }
        if rule.enforceOnWriteOnly { lines.append("  Enforcement: writes only") }
        lines.append(contentsOf: doubleStarParentMatchingLines(for: rule))
        lines.append(contentsOf: responsibleProcessChecksLines(for: rule))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - update_rule

    @MainActor
    private func updateRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let updated = try mcpRuleToUpdate(arguments, userRules: policyStore.userRules)
        switch try await policyStore.update(updated) {
        case .updated:
            break
        case .ruleNotFound:
            throw MCPToolFailure.userRuleNotFound(updated.id)
        }
        var lines = [
            "Rule updated:",
            "  ID: \(updated.id.uuidString)",
            "  Path: \(updated.protectedPathPrefix)",
            "  Signatures: \(updated.allowedSignatures.map(\.description).joined(separator: ", "))",
        ]
        if updated.enforceOnWriteOnly { lines.append("  Enforcement: writes only") }
        lines.append(contentsOf: doubleStarParentMatchingLines(for: updated))
        lines.append(contentsOf: responsibleProcessChecksLines(for: updated))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - remove_rule

    @MainActor
    private func removeRule(_ arguments: MCPArguments) async throws -> JSONValue {
        let rule = try mcpRuleToRemove(arguments, userRules: policyStore.userRules)
        try await policyStore.remove(rule)
        return MCPToolResult.text("Rule removed: \(rule.id.uuidString) (\(rule.protectedPathPrefix))")
    }

    // MARK: - list_presets

    @MainActor
    private func listPresets() -> JSONValue {
        let userRules = policyStore.userRules
        var lines: [String] = ["App Protection Presets:"]
        for preset in builtInPresets {
            let state = preset.enabledState(in: userRules)
            let drifted = preset.hasDrifted(in: userRules)
            let stateLabel: String
            switch state {
            case .enabled:          stateLabel = drifted ? "enabled (drifted)" : "enabled"
            case .partiallyEnabled: stateLabel = "partial"
            case .disabled:         stateLabel = "disabled"
            }
            lines.append("\n[\(stateLabel)] \(preset.appName) — \(preset.id)")
            lines.append("  Installed: \(preset.isInstalled)")
            for rule in preset.rules {
                let writesOnlyTag = rule.enforceOnWriteOnly ? " [writes only]" : ""
                lines.append("  Rule [\(rule.id.uuidString)]: \(rule.protectedPathPrefix)\(writesOnlyTag)\(doubleStarCompatibilityTag(for: rule))")
                if !rule.allowedSignatures.isEmpty {
                    lines.append("    Sigs: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))")
                }
            }
        }
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - list_quiet_entries

    @MainActor
    private func listQuietEntries() -> JSONValue {
        let store = quietListStore
        var lines = ["=== Baseline Quiet Entries (\(store.baselineEntries.count)) ==="]
        lines.append(contentsOf: store.baselineEntries.map(formatQuietEntry))
        lines.append("\n=== Managed Quiet Entries (\(store.managedEntries.count)) ===")
        lines.append(contentsOf: store.managedEntries.map(formatQuietEntry))
        lines.append("\n=== User Quiet Entries (\(store.userEntries.count)) ===")
        lines.append(contentsOf: store.userEntries.map(formatQuietEntry))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - add_quiet_entry

    @MainActor
    private func addQuietEntry(_ arguments: MCPArguments) async throws -> JSONValue {
        let store = quietListStore
        let entry = try mcpQuietEntryToAdd(arguments, existingEntries: store.baselineEntries + store.managedEntries + store.userEntries)
        try await store.add(entry)
        return MCPToolResult.text("Quiet entry added:\n\(formatQuietEntry(entry))")
    }

    // MARK: - remove_quiet_entry

    @MainActor
    private func removeQuietEntry(_ arguments: MCPArguments) async throws -> JSONValue {
        let entry = try mcpQuietEntryToRemove(arguments, userEntries: quietListStore.userEntries)
        try await quietListStore.remove(entry)
        return MCPToolResult.text("Quiet entry removed:\n\(formatQuietEntry(entry))")
    }

    // MARK: - Helpers

    private func formatQuietEntry(_ entry: QuietListEntry) -> String {
        let match = entry.processPath.isEmpty ? "signing ID \(entry.signingID)" : "process path \(entry.processPath)"
        return "  [\(entry.id.uuidString)] \(match) (\(quietEntrySignerLabel(entry)))"
    }

    private func quietEntrySignerLabel(_ entry: QuietListEntry) -> String {
        if entry.platformBinary { return "platform binary" }
        if entry.teamID.isEmpty { return "any signer" }
        return "team \(entry.teamID)"
    }

    private func doubleStarParentMatchingLines(for rule: FAARule) -> [String] {
        guard patternContainsDoubleStarComponent(rule.protectedPathPrefix) else { return [] }
        guard rule.usesDoubleStarCompatibilityMode else { return ["  Parent directories: all nested directories"] }
        return [
            "  Parent directories: stop at ** (compatibility mode)",
            "  Warning: \(DoubleStarCompatibilityCopy.warning)",
        ]
    }

    private func responsibleProcessChecksLines(for rule: FAARule) -> [String] {
        guard rule.responsibleProcessChecks != defaultResponsibleProcessChecks else { return [] }
        guard !rule.responsibleProcessChecks.isEmpty else { return ["  Responsible process checks: none"] }
        return ["  Responsible process checks: \(rule.responsibleProcessChecks.map(\.description).joined(separator: ", "))"]
    }

    private func doubleStarCompatibilityTag(for rule: FAARule) -> String {
        rule.usesDoubleStarCompatibilityMode ? " [** compatibility]" : ""
    }

    private func responsibleProcessChecksParameterDescription(omittedMeans: String) -> String {
        "Signatures as [\"teamID:signingID\"]. A process that matches an entry is checked against this rule as its responsible process, not as itself. Pass [] to check every process as itself. Wildcard entries (\"*\" as team ID or signing ID) are refused. An entry outside the default list needs acknowledge_allow_risk. Omit for \(omittedMeans)."
    }

    private let allowRiskParameterDescription = "Set to true only when the user accepts the risk of this rule. The risk is a Spotlight indexer (com.apple.mdworker, com.apple.mdworker_shared, com.apple.mds, com.apple.mdsync, or a wildcard that covers them), which lets any account read the protected files with mdimport, or a WebKit service (com.apple.WebKit.Networking, com.apple.WebKit.WebContent, com.apple.WebKit.GPU and the com.apple.WebKit.WebContent variants) allowed without a responsible process check, which lets any app that shows web content read the protected files, or a responsible_process_checks entry outside the default list, which lets any process that the responsible app starts use this rule's access. Without this flag such a rule is refused and not saved."

    private func matchesPathPattern(_ path: String, pattern: String) -> Bool {
        guard pattern.contains("*") else { return path.hasPrefix(pattern) }
        let escaped = NSRegularExpression.escapedPattern(for: pattern)
            .replacingOccurrences(of: "\\*", with: "[^/]+")
        guard let regex = try? NSRegularExpression(pattern: "^\(escaped)(/.*)?$") else {
            return path.hasPrefix(pattern)
        }
        return regex.firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil
    }

    private func formatRule(_ rule: FAARule) -> String {
        let writesOnlyTag = rule.enforceOnWriteOnly ? " [writes only]" : ""
        var lines = ["  [\(rule.id.uuidString)] \(rule.protectedPathPrefix)\(writesOnlyTag)\(doubleStarCompatibilityTag(for: rule))"]
        if !rule.allowedSignatures.isEmpty {
            lines.append("    Signatures: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))")
        }
        lines.append(contentsOf: responsibleProcessChecksLines(for: rule).map { "  " + $0 })
        return lines.joined(separator: "\n")
    }

    private func unauthorizedResponse(id: JSONValue?) -> MCPResponse {
        MCPResponse(error: MCPRPCError(code: -32600, message: "Unauthorized: connection not authenticated. Send initialize first."), id: id)
    }

    private var initializeResult: JSONValue {
        .object([
            "protocolVersion": .string("2024-11-05"),
            "capabilities": .object(["tools": .object([:])]),
            "serverInfo": .object(["name": .string("clearancekit"), "version": .string("1.0")])
        ])
    }

    // MARK: - Tool definitions

    @MainActor
    private var toolDefinitions: [JSONValue] {
        MCPToolName.listed(quietListTools: quietListToolsStore.access).map(toolDefinition(for:))
    }

    private func toolDefinition(for tool: MCPToolName) -> JSONValue {
        switch tool {
        case .listEvents:
            return toolDef(
                name: .listEvents,
                description: "List recent file access events observed by ClearanceKit, grouped by unique process. Denied events appear first — these signing IDs need to be added to the rule. For each denied process, distinct deny patterns are shown with operation type, primary path, secondary path (for rename/link/copyfile/exchangedata/clone), and decision reason — the secondary path is essential for diagnosing dual-path denies. Supports * wildcard in path_prefix (e.g. /Users/*/Library/Mail).",
                params: [
                    "path_prefix": (type: "string",  description: "Path prefix filter, supports * wildcard", required: false),
                    "limit":       (type: "integer", description: "Max unique processes to return (default 200, maximum 1000)", required: false)
                ]
            )
        case .listRules:
            return toolDef(
                name: .listRules,
                description: "List all active FAA rules: baseline (built-in), managed (MDM), and user rules.",
                params: [:]
            )
        case .addRule:
            return toolDef(
                name: .addRule,
                description: "Add a new user FAA rule. Requires Touch ID. Pass allowed_signatures: [] to create a blank discovery rule — ClearanceKit will deny and log all access, letting you collect signing IDs via list_events.",
                params: [
                    "protected_path_prefix":  (type: "string",  description: "Path to protect (e.g. /Users/*/Library/Mail)", required: true),
                    "allowed_signatures":     (type: "array",   description: "Allowed signing IDs as [\"teamID:signingID\"]. Apple binaries: \"apple:com.apple.Foo\". Omit for an empty list.", required: false),
                    "enforce_on_write_only":  (type: "boolean", description: "When true, the rule only enforces on writes (rename/unlink/link/create/truncate/copyfile/exchangedata/clone, plus opens with FWRITE/O_APPEND/O_TRUNC). Reads from any process pass through. Defaults to false.", required: false),
                    "double_star_parent_matching": (type: "string", description: "Only for patterns with a ** component. \"all_nested_directories\" (default): a rename, clone or copy of any directory that can hold a protected path needs this rule's permission. \"stop_at_double_star\": compatibility mode. Directories below ** can be moved or copied without this rule's permission, so protected files can be moved out of the protected location.", required: false),
                    "responsible_process_checks": (type: "array", description: responsibleProcessChecksParameterDescription(omittedMeans: "the default list: com.apple.WebKit.Networking, com.apple.WebKit.WebContent, com.apple.WebKit.GPU, com.apple.WebKit.WebContent.CaptivePortal, com.apple.WebKit.WebContent.Development and com.apple.WebKit.WebContent.EnhancedSecurity"), required: false),
                    "id":                     (type: "string",  description: "Optional deterministic UUID (from APP_PROTECTIONS_PLAN.md allocation)", required: false),
                    "acknowledge_allow_risk": (type: "boolean", description: allowRiskParameterDescription, required: false)
                ]
            )
        case .updateRule:
            return toolDef(
                name: .updateRule,
                description: "Replace the allowed_signatures list on an existing user rule. Requires Touch ID. allowed_signatures is required: pass the complete list, including the entries to keep. enforce_on_write_only, double_star_parent_matching and responsible_process_checks are preserved from the existing rule when omitted.",
                params: [
                    "id":                     (type: "string",  description: "UUID of the user rule to update", required: true),
                    "allowed_signatures":     (type: "array",   description: "Complete new list of signatures as [\"teamID:signingID\"]", required: true),
                    "enforce_on_write_only":  (type: "boolean", description: "Optional override of the rule's write-only enforcement flag. Omit to preserve the current value.", required: false),
                    "double_star_parent_matching": (type: "string", description: "Optional: \"all_nested_directories\" or \"stop_at_double_star\" (compatibility mode, directories below ** can be moved or copied without this rule's permission). Omit to preserve the current value.", required: false),
                    "responsible_process_checks": (type: "array", description: responsibleProcessChecksParameterDescription(omittedMeans: "the current value of the rule"), required: false),
                    "acknowledge_allow_risk": (type: "boolean", description: allowRiskParameterDescription, required: false)
                ]
            )
        case .removeRule:
            return toolDef(
                name: .removeRule,
                description: "Remove a user FAA rule by ID. Requires Touch ID.",
                params: [
                    "id": (type: "string", description: "UUID of the user rule to remove", required: true)
                ]
            )
        case .listPresets:
            return toolDef(
                name: .listPresets,
                description: "List all built-in app protection presets with enabled state and per-rule UUIDs.",
                params: [:]
            )
        case .listQuietEntries:
            return toolDef(
                name: .listQuietEntries,
                description: "List all quiet list entries: baseline (built-in), managed (MDM), and user entries. Denies from a quieted process are still enforced and logged, but do not show a notification.",
                params: [:]
            )
        case .addQuietEntry:
            return toolDef(
                name: .addQuietEntry,
                description: "Add a user quiet list entry. Requires Touch ID. Denies from a matching process are still enforced and logged, but do not show a notification. Pass signature or process_path, not both. Wildcard signatures are refused.",
                params: [
                    "signature":    (type: "string", description: "Signature as \"teamID:signingID\". Apple binaries: \"apple:com.apple.Foo\", which matches the signing ID on platform binaries only.", required: false),
                    "process_path": (type: "string", description: "Absolute path of the process executable. Use only for a process without a team ID.", required: false)
                ]
            )
        case .removeQuietEntry:
            return toolDef(
                name: .removeQuietEntry,
                description: "Remove a user quiet list entry by ID. Requires Touch ID.",
                params: [
                    "id": (type: "string", description: "UUID of the user quiet list entry to remove", required: true)
                ]
            )
        }
    }

    private func toolDef(
        name: MCPToolName,
        description: String,
        params: [String: (type: String, description: String, required: Bool)]
    ) -> JSONValue {
        var properties: [String: JSONValue] = [:]
        var required: [JSONValue] = []
        for (paramName, info) in params {
            var prop: [String: JSONValue] = ["type": .string(info.type), "description": .string(info.description)]
            if info.type == "array" { prop["items"] = .object(["type": .string("string")]) }
            properties[paramName] = .object(prop)
            if info.required { required.append(.string(paramName)) }
        }
        var schema: [String: JSONValue] = ["type": .string("object"), "properties": .object(properties)]
        if !required.isEmpty { schema["required"] = .array(required) }
        return .object(["name": .string(name.rawValue), "description": .string(description), "inputSchema": .object(schema)])
    }
}
