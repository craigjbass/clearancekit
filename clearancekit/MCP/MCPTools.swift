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

    static func responding(_ response: MCPResponse) -> MCPDispatchOutcome {
        MCPDispatchOutcome(response: response, newSessionID: nil, pendingCommit: nil, runPendingCommit: false)
    }
}

struct MCPDispatcher {
    let sessionStore: MCPSessionStore
    let policyStore: PolicyStore
    let quietListStore: QuietListStore
    private let quietListToolsStore: MCPQuietListToolsStore
    let xpcClient: XPCClient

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
            return handleInitialized(request, sessionID: sessionID, hasPendingCommit: hasPendingCommit)
        case "tools/list":
            return handleToolsList(request, sessionID: sessionID)
        case "tools/call":
            return await handleToolsCall(request, sessionID: sessionID)
        default:
            return .responding(MCPResponse(error: MCPRPCError(code: -32601, message: "Method not found: \(request.method)"), id: request.id))
        }
    }

    // MARK: - Handshake confirmation

    private func handleInitialized(_ request: MCPRequest, sessionID: UUID?, hasPendingCommit: Bool) -> MCPDispatchOutcome {
        // Handshake confirmation. The session must already have been issued
        // (sessionID set) by a prior `initialize`. Either the session was
        // already committed (re-sent notification) or there is a pending
        // commit waiting to be run.
        guard sessionID != nil else {
            return .responding(unauthorizedResponse(id: request.id))
        }
        return MCPDispatchOutcome(
            response: MCPResponse(result: .null, id: request.id),
            newSessionID: nil,
            pendingCommit: nil,
            runPendingCommit: hasPendingCommit
        )
    }

    // MARK: - Tool list and tool call

    @MainActor
    private func handleToolsList(_ request: MCPRequest, sessionID: UUID?) -> MCPDispatchOutcome {
        guard let id = sessionID, sessionStore.isValid(id) else {
            return .responding(unauthorizedResponse(id: request.id))
        }
        return .responding(MCPResponse(result: .object(["tools": .array(toolDefinitions)]), id: request.id))
    }

    @MainActor
    private func handleToolsCall(_ request: MCPRequest, sessionID: UUID?) async -> MCPDispatchOutcome {
        guard let id = sessionID, sessionStore.isValid(id) else {
            return .responding(unauthorizedResponse(id: request.id))
        }
        guard let name = request.params?["name"]?.stringValue else {
            return .responding(MCPResponse(error: MCPRPCError(code: -32602, message: "Missing tool name"), id: request.id))
        }
        switch MCPArguments.resolve(params: request.params) {
        case .arguments(let arguments):
            return .responding(await callTool(name: name, arguments: arguments, sessionID: id, requestID: request.id))
        case .notAnObject(let received):
            return .responding(MCPResponse(error: MCPRPCError(code: -32602, message: "Invalid params: arguments must be an object, got \(received)"), id: request.id))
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
        } catch {
            return toolErrorResponse(error, toolName: name, requestID: requestID)
        }
    }

    private func toolErrorResponse(_ error: Error, toolName name: String, requestID: JSONValue?) -> MCPResponse {
        switch error {
        case let failure as MCPToolFailure:
            return MCPResponse(result: MCPToolResult.failure(failure), id: requestID)
        case let failure as CELRuleSaveFailure:
            return MCPResponse(result: MCPToolResult.failure(.ruleNotSaved(failure)), id: requestID)
        case let failure as PolicyServiceError:
            return MCPResponse(result: MCPToolResult.failure(.writeNotSaved(failure)), id: requestID)
        case let authenticationError as LAError:
            logger.info("MCPDispatcher: \(name, privacy: .public) authentication refused, LAError code \(authenticationError.code.rawValue, privacy: .public)")
            return MCPResponse(result: MCPToolResult.failure(.authenticationFailed), id: requestID)
        default:
            logger.error("MCPDispatcher: \(name, privacy: .public) failed with an unexpected error: \(String(describing: error), privacy: .private)")
            return MCPResponse(error: MCPRPCError(code: -32603, message: "Internal error"), id: requestID)
        }
    }

    @MainActor
    private func run(_ tool: MCPToolName, arguments: MCPArguments) async throws -> JSONValue {
        switch tool {
        case .events(let eventTool):        return try runEventTool(eventTool, arguments: arguments)
        case .rules(let ruleTool):          return try await runRuleTool(ruleTool, arguments: arguments)
        case .presets(let presetTool):      return try runPresetTool(presetTool)
        case .quietList(let quietListTool): return try await runQuietListTool(quietListTool, arguments: arguments)
        }
    }

    // MARK: - Helpers

    func resolvedListLimit(_ arguments: MCPArguments) throws -> Int {
        switch MCPListLimit.resolve(requested: try arguments.optionalInt(.limit)) {
        case .valid(let resolved):
            return resolved
        case .outOfRange(let requested):
            throw MCPToolFailure.limitOutOfRange(requested: requested)
        }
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
        case .events(let eventTool):        return eventToolDefinition(for: eventTool)
        case .rules(let ruleTool):          return ruleToolDefinition(for: ruleTool)
        case .presets(let presetTool):      return presetToolDefinition(for: presetTool)
        case .quietList(let quietListTool): return quietListToolDefinition(for: quietListTool)
        }
    }
}
