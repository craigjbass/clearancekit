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

enum MCPDispatcher {
    @MainActor
    static func dispatch(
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
            guard let id = sessionID, MCPSessionStore.shared.isValid(id) else {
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
            guard let id = sessionID, MCPSessionStore.shared.isValid(id) else {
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
            let args = request.params?["arguments"]?.objectValue ?? [:]
            let response = await callTool(name: name, args: args, sessionID: id, requestID: request.id)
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
    private static func handleInitialize(
        _ request: MCPRequest,
        isStillConnected: @escaping @Sendable () -> Bool,
        closeFn: @escaping @Sendable () -> Void
    ) async -> MCPDispatchOutcome {
        let clientName    = request.params?["clientInfo"]?["name"]?.stringValue    ?? "Unknown"
        let clientVersion = request.params?["clientInfo"]?["version"]?.stringValue ?? ""

        do {
            let sessionID = try await MCPSessionStore.shared.issueSession(
                clientName: clientName,
                isStillConnected: isStillConnected
            )
            let commit: MCPSessionCommit = {
                MCPSessionStore.shared.commitSession(
                    id: sessionID,
                    clientName: clientName,
                    clientVersion: clientVersion,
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

    private static func initializeRefused(_ request: MCPRequest, message: String) -> MCPDispatchOutcome {
        MCPDispatchOutcome(
            response: MCPResponse(error: MCPRPCError(code: -32600, message: message), id: request.id),
            newSessionID: nil,
            pendingCommit: nil,
            runPendingCommit: false
        )
    }

    // MARK: - Tool dispatch

    @MainActor
    private static func callTool(
        name: String,
        args: [String: JSONValue],
        sessionID: UUID,
        requestID: JSONValue?
    ) async -> MCPResponse {
        MCPSessionStore.shared.recordToolCall(sessionID: sessionID, tool: name)
        guard let tool = MCPToolName(rawValue: name) else {
            return MCPResponse(error: MCPRPCError(code: -32601, message: "Unknown tool: \(name)"), id: requestID)
        }
        do {
            return MCPResponse(result: try await run(tool, args: args), id: requestID)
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
    private static func run(_ tool: MCPToolName, args: [String: JSONValue]) async throws -> JSONValue {
        switch tool {
        case .listEvents:  return try listEvents(args: args)
        case .listRules:   return listRules()
        case .addRule:     return try await addRule(args: args)
        case .updateRule:  return try await updateRule(args: args)
        case .removeRule:  return try await removeRule(args: args)
        case .listPresets: return listPresets()
        }
    }

    // MARK: - list_events

    @MainActor
    private static func listEvents(args: [String: JSONValue]) throws -> JSONValue {
        let pathPrefix = args["path_prefix"]?.stringValue
        let limit: Int
        switch MCPListLimit.resolve(requested: args["limit"]?.intValue) {
        case .valid(let resolved):
            limit = resolved
        case .outOfRange(let requested):
            throw MCPToolFailure.limitOutOfRange(requested: requested)
        }

        let allEvents = XPCClient.shared.events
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

        struct DenyExample {
            let operation: String
            let path: String
            let secondaryPath: String?
            let reason: String
            var count: Int
        }

        struct ProcessEntry {
            let signingID: String
            let teamID: String
            let processPath: String
            var denied: Int
            var allowed: Int
            let examplePath: String
            var denyExamples: [String: DenyExample]
        }

        var processMap: [String: ProcessEntry] = [:]
        for event in events {
            let key = "\(event.teamID):\(event.signingID)"
            var entry = processMap[key] ?? ProcessEntry(
                signingID: event.signingID,
                teamID: event.teamID,
                processPath: event.processPath,
                denied: 0,
                allowed: 0,
                examplePath: event.path,
                denyExamples: [:]
            )
            if event.accessAllowed {
                entry.allowed += 1
            } else {
                entry.denied += 1
                let dualKey = event.secondaryPath != nil ? "dual" : "single"
                let denyKey = "\(event.operation)|\(dualKey)|\(event.decisionReason)"
                if var existing = entry.denyExamples[denyKey] {
                    existing.count += 1
                    entry.denyExamples[denyKey] = existing
                } else {
                    entry.denyExamples[denyKey] = DenyExample(
                        operation: event.operation,
                        path: event.path,
                        secondaryPath: event.secondaryPath,
                        reason: event.decisionReason,
                        count: 1
                    )
                }
            }
            processMap[key] = entry
        }

        let entries = Array(processMap.values).sorted { $0.denied > $1.denied }.prefix(limit)

        var lines: [String] = ["Unique processes (\(entries.count)) from \(events.count) events:"]
        for entry in entries {
            let status = entry.denied > 0 ? "DENIED" : "allowed"
            lines.append("\n[\(status)] \(entry.teamID):\(entry.signingID)")
            lines.append("  Process: \(entry.processPath)")
            lines.append("  Events: \(entry.denied) denied, \(entry.allowed) allowed")
            if pathPrefix == nil { lines.append("  Example path: \(entry.examplePath)") }

            let denyPatterns = entry.denyExamples.values.sorted { $0.count > $1.count }.prefix(5)
            for example in denyPatterns {
                lines.append("  Denied ×\(example.count): \(example.operation) \(example.path)")
                if let secondary = example.secondaryPath {
                    lines.append("    -> \(secondary)")
                }
                if !example.reason.isEmpty {
                    lines.append("    reason: \(example.reason)")
                }
            }
        }
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - list_rules

    @MainActor
    private static func listRules() -> JSONValue {
        let store = PolicyStore.shared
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
    private static func addRule(args: [String: JSONValue]) async throws -> JSONValue {
        guard let pathPrefix = args["protected_path_prefix"]?.stringValue, !pathPrefix.isEmpty else {
            throw MCPToolFailure.missingParameter(.protectedPathPrefix)
        }
        let signatures = try parseSignatures(.allowedSignatures, from: args["allowed_signatures"])
        let id = args["id"]?.stringValue.flatMap { UUID(uuidString: $0) } ?? UUID()
        let enforceOnWriteOnly = args["enforce_on_write_only"]?.boolValue ?? false
        let doubleStarParentMatching = try parseDoubleStarParentMatching(from: args["double_star_parent_matching"]) ?? .allNestedDirectories
        let responsibleProcessChecks = try parseOptionalSignatures(.responsibleProcessChecks, from: args["responsible_process_checks"])
        try requireNoWildcardResponsibleProcessChecks(responsibleProcessChecks)
        let rule = ruleForMCPAdd(
            id: id,
            protectedPathPrefix: pathPrefix,
            allowedSignatures: signatures,
            enforceOnWriteOnly: enforceOnWriteOnly,
            doubleStarParentMatching: doubleStarParentMatching,
            responsibleProcessChecks: responsibleProcessChecks
        )
        try requireAllowRiskAcknowledgement(for: rule, acknowledgement: allowRiskAcknowledgement(from: args))
        try await PolicyStore.shared.add(rule)
        var lines = ["Rule added:", "  ID: \(rule.id.uuidString)", "  Path: \(pathPrefix)"]
        if !signatures.isEmpty { lines.append("  Signatures: \(signatures.map(\.description).joined(separator: ", "))") }
        if enforceOnWriteOnly { lines.append("  Enforcement: writes only") }
        lines.append(contentsOf: doubleStarParentMatchingLines(for: rule))
        lines.append(contentsOf: responsibleProcessChecksLines(for: rule))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - update_rule

    @MainActor
    private static func updateRule(args: [String: JSONValue]) async throws -> JSONValue {
        guard let idString = args["id"]?.stringValue, let id = UUID(uuidString: idString) else {
            throw MCPToolFailure.missingParameter(.id)
        }
        let store = PolicyStore.shared
        guard let existing = store.userRules.first(where: { $0.id == id }) else {
            throw MCPToolFailure.userRuleNotFound(id)
        }
        let signatures = try parseSignatures(.allowedSignatures, from: args["allowed_signatures"])
        let enforceOnWriteOnly = args["enforce_on_write_only"]?.boolValue ?? existing.enforceOnWriteOnly
        let doubleStarParentMatching = try parseDoubleStarParentMatching(from: args["double_star_parent_matching"]) ?? existing.doubleStarParentMatching
        let responsibleProcessChecks = try parseOptionalSignatures(.responsibleProcessChecks, from: args["responsible_process_checks"])
        try requireNoWildcardResponsibleProcessChecks(responsibleProcessChecks)
        let updated = ruleForMCPUpdate(
            existing: existing,
            allowedSignatures: signatures,
            enforceOnWriteOnly: enforceOnWriteOnly,
            doubleStarParentMatching: doubleStarParentMatching,
            responsibleProcessChecks: responsibleProcessChecks
        )
        try requireAllowRiskAcknowledgement(for: updated, acknowledgement: allowRiskAcknowledgement(from: args))
        try await store.update(updated)
        var lines = [
            "Rule updated:",
            "  ID: \(updated.id.uuidString)",
            "  Path: \(updated.protectedPathPrefix)",
            "  Signatures: \(signatures.map(\.description).joined(separator: ", "))",
        ]
        if enforceOnWriteOnly { lines.append("  Enforcement: writes only") }
        lines.append(contentsOf: doubleStarParentMatchingLines(for: updated))
        lines.append(contentsOf: responsibleProcessChecksLines(for: updated))
        return MCPToolResult.text(lines.joined(separator: "\n"))
    }

    // MARK: - remove_rule

    @MainActor
    private static func removeRule(args: [String: JSONValue]) async throws -> JSONValue {
        guard let idString = args["id"]?.stringValue, let id = UUID(uuidString: idString) else {
            throw MCPToolFailure.missingParameter(.id)
        }
        let store = PolicyStore.shared
        guard let rule = store.userRules.first(where: { $0.id == id }) else {
            throw MCPToolFailure.userRuleNotFound(id)
        }
        try await store.remove(rule)
        return MCPToolResult.text("Rule removed: \(idString) (\(rule.protectedPathPrefix))")
    }

    // MARK: - list_presets

    @MainActor
    private static func listPresets() -> JSONValue {
        let userRules = PolicyStore.shared.userRules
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

    // MARK: - Helpers

    private static func parseDoubleStarParentMatching(from value: JSONValue?) throws -> DoubleStarParentMatching? {
        guard let value else { return nil }
        guard let name = value.stringValue else {
            throw MCPToolFailure.wrongParameterType(.doubleStarParentMatching, expected: .string, received: value.typeName)
        }
        guard let matching = DoubleStarParentMatching(rawValue: name) else {
            throw MCPToolFailure.unknownDoubleStarParentMatching(received: name)
        }
        return matching
    }

    private static func doubleStarParentMatchingLines(for rule: FAARule) -> [String] {
        guard patternContainsDoubleStarComponent(rule.protectedPathPrefix) else { return [] }
        guard rule.usesDoubleStarCompatibilityMode else { return ["  Parent directories: all nested directories"] }
        return [
            "  Parent directories: stop at ** (compatibility mode)",
            "  Warning: \(DoubleStarCompatibilityCopy.warning)",
        ]
    }

    private static func responsibleProcessChecksLines(for rule: FAARule) -> [String] {
        guard rule.responsibleProcessChecks != defaultResponsibleProcessChecks else { return [] }
        guard !rule.responsibleProcessChecks.isEmpty else { return ["  Responsible process checks: none"] }
        return ["  Responsible process checks: \(rule.responsibleProcessChecks.map(\.description).joined(separator: ", "))"]
    }

    private static func parseOptionalSignatures(_ parameter: MCPParameter, from value: JSONValue?) throws -> [ProcessSignature]? {
        guard let value else { return nil }
        return try parseSignatures(parameter, from: value)
    }

    private static func doubleStarCompatibilityTag(for rule: FAARule) -> String {
        rule.usesDoubleStarCompatibilityMode ? " [** compatibility]" : ""
    }

    private static func allowRiskAcknowledgement(from args: [String: JSONValue]) -> AllowRiskAcknowledgement {
        args["acknowledge_allow_risk"]?.boolValue == true ? .acknowledged : .notAcknowledged
    }

    private static func responsibleProcessChecksParameterDescription(omittedMeans: String) -> String {
        "Signatures as [\"teamID:signingID\"]. A process that matches an entry is checked against this rule as its responsible process, not as itself. Pass [] to check every process as itself. Wildcard entries (\"*\" as team ID or signing ID) are refused. An entry outside the default list needs acknowledge_allow_risk. Omit for \(omittedMeans)."
    }

    private static let allowRiskParameterDescription = "Set to true only when the user accepts the risk of this rule. The risk is a Spotlight indexer (com.apple.mdworker, com.apple.mdworker_shared, com.apple.mds, com.apple.mdsync, or a wildcard that covers them), which lets any account read the protected files with mdimport, or a WebKit service (com.apple.WebKit.Networking, com.apple.WebKit.WebContent, com.apple.WebKit.GPU and the com.apple.WebKit.WebContent variants) allowed without a responsible process check, which lets any app that shows web content read the protected files, or a responsible_process_checks entry outside the default list, which lets any process that the responsible app starts use this rule's access. Without this flag such a rule is refused and not saved."

    private static func parseSignatures(_ parameter: MCPParameter, from value: JSONValue?) throws -> [ProcessSignature] {
        guard let value else { return [] }
        let array = try resolveArray(parameter, from: value)
        return try array.map { item in
            guard let entry = item.stringValue else {
                throw MCPToolFailure.wrongArrayElementType(parameter, received: item.typeName)
            }
            guard let signature = parseSignature(entry) else {
                throw MCPToolFailure.malformedSignature(parameter, entry: entry)
            }
            return signature
        }
    }

    /// Resolves a JSONValue to an array, handling the case where the MCP client
    /// serializes array parameters as a JSON-encoded string instead of a native array.
    private static func resolveArray(_ parameter: MCPParameter, from value: JSONValue) throws -> [JSONValue] {
        if let array = value.arrayValue { return array }
        if let encoded = value.stringValue,
           let data = encoded.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(JSONValue.self, from: data),
           let array = decoded.arrayValue {
            return array
        }
        throw MCPToolFailure.wrongParameterType(parameter, expected: .array, received: value.typeName)
    }

    private static func parseSignature(_ s: String) -> ProcessSignature? {
        guard let colonIndex = s.firstIndex(of: ":") else { return nil }
        let team = String(s[s.startIndex..<colonIndex])
        let signing = String(s[s.index(after: colonIndex)...])
        guard !signing.isEmpty else { return nil }
        return ProcessSignature(teamID: team.isEmpty ? appleTeamID : team, signingID: signing)
    }

    private static func matchesPathPattern(_ path: String, pattern: String) -> Bool {
        guard pattern.contains("*") else { return path.hasPrefix(pattern) }
        let escaped = NSRegularExpression.escapedPattern(for: pattern)
            .replacingOccurrences(of: "\\*", with: "[^/]+")
        guard let regex = try? NSRegularExpression(pattern: "^\(escaped)(/.*)?$") else {
            return path.hasPrefix(pattern)
        }
        return regex.firstMatch(in: path, range: NSRange(path.startIndex..., in: path)) != nil
    }

    private static func formatRule(_ rule: FAARule) -> String {
        let writesOnlyTag = rule.enforceOnWriteOnly ? " [writes only]" : ""
        var lines = ["  [\(rule.id.uuidString)] \(rule.protectedPathPrefix)\(writesOnlyTag)\(doubleStarCompatibilityTag(for: rule))"]
        if !rule.allowedSignatures.isEmpty {
            lines.append("    Signatures: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))")
        }
        lines.append(contentsOf: responsibleProcessChecksLines(for: rule).map { "  " + $0 })
        return lines.joined(separator: "\n")
    }

    private static func unauthorizedResponse(id: JSONValue?) -> MCPResponse {
        MCPResponse(error: MCPRPCError(code: -32600, message: "Unauthorized: connection not authenticated. Send initialize first."), id: id)
    }

    private static var initializeResult: JSONValue {
        .object([
            "protocolVersion": .string("2024-11-05"),
            "capabilities": .object(["tools": .object([:])]),
            "serverInfo": .object(["name": .string("clearancekit"), "version": .string("1.0")])
        ])
    }

    // MARK: - Tool definitions

    private static var toolDefinitions: [JSONValue] {
        MCPToolName.allCases.map(toolDefinition(for:))
    }

    private static func toolDefinition(for tool: MCPToolName) -> JSONValue {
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
                    "allowed_signatures":     (type: "array",   description: "Allowed signing IDs as [\"teamID:signingID\"]. Apple binaries: \"apple:com.apple.Foo\".", required: false),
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
                description: "Replace the allowed_signatures list on an existing user rule. Requires Touch ID. enforce_on_write_only, double_star_parent_matching and responsible_process_checks are preserved from the existing rule when omitted.",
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
        }
    }

    private static func toolDef(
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
