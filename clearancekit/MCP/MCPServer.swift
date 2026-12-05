//
//  MCPServer.swift
//  clearancekit
//
//  MCP transport: Unix domain socket at MCPServer.socketPath (inside the app sandbox container).
//  Each connection reads/writes newline-delimited JSON-RPC (MCP stdio framing).
//

import Foundation
import Darwin
import os

// MARK: - JSON-RPC Types

struct MCPRequest: Decodable {
    let jsonrpc: String
    let method: String
    let params: JSONValue?
    let id: JSONValue?
}

struct MCPResponse: Encodable {
    let jsonrpc: String = "2.0"
    let result: JSONValue?
    let error: MCPRPCError?
    let id: JSONValue?

    init(result: JSONValue, id: JSONValue?) {
        self.result = result; self.error = nil; self.id = id
    }

    init(error: MCPRPCError, id: JSONValue?) {
        self.result = nil; self.error = error; self.id = id
    }

    private enum CodingKeys: String, CodingKey { case jsonrpc, result, error, id }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(jsonrpc, forKey: .jsonrpc)
        if let result { try c.encode(result, forKey: .result) }
        if let error  { try c.encode(error,  forKey: .error) }
        try c.encodeIfPresent(id, forKey: .id)
    }
}

struct MCPRPCError: Encodable {
    let code: Int
    let message: String
}

private let logger = Logger(subsystem: "uk.craigbass.clearancekit", category: "mcp-server")

// MARK: - MCPServer

final class MCPServer: @unchecked Sendable {
    static let socketPath: String = {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return "\(home)/.clearancekit/mcp.sock"
    }()

    private let queue: DispatchQueue
    private let dispatcher: MCPDispatcher
    private var serverFd: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var activeConnections: [Int32: MCPSocketConnection] = [:]

    init(queue: DispatchQueue, dispatcher: MCPDispatcher) {
        self.queue = queue
        self.dispatcher = dispatcher
    }

    func start() {
        guard serverFd < 0 else { return }

        // sun_path has a fixed capacity; fail fast rather than silently truncating.
        let maxPathLen = MemoryLayout<sockaddr_un>.size
            - MemoryLayout<UInt8>.size        // sun_len
            - MemoryLayout<sa_family_t>.size  // sun_family
            - 1                               // null terminator
        guard Self.socketPath.utf8.count <= maxPathLen else {
            logger.error("MCPServer: socket path too long (\(Self.socketPath.utf8.count) bytes, max \(maxPathLen))")
            return
        }

        guard prepareOwnerOnlySocketDirectory() else { return }

        serverFd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard serverFd >= 0 else {
            logger.error("MCPServer: socket() failed errno=\(errno) \(String(cString: strerror(errno)), privacy: .public)")
            return
        }

        Darwin.unlink(Self.socketPath)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathLen = Self.socketPath.utf8.count
        addr.sun_len = UInt8(MemoryLayout<UInt8>.size + MemoryLayout<sa_family_t>.size + pathLen + 1)

        let pathBytes = Array(Self.socketPath.utf8) + [0]
        withUnsafeMutableBytes(of: &addr.sun_path) { dest in
            for (i, byte) in pathBytes.enumerated() where i < dest.count {
                dest[i] = byte
            }
        }

        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(serverFd, $0, addrLen)
            }
        }
        guard bound == 0 else {
            logger.error("MCPServer: bind() failed errno=\(errno) \(String(cString: strerror(errno)), privacy: .public)")
            Darwin.close(serverFd)
            serverFd = -1
            return
        }

        guard Darwin.chmod(Self.socketPath, Self.socketMode) == 0 else {
            logger.error("MCPServer: chmod() of the socket failed errno=\(errno) \(String(cString: strerror(errno)), privacy: .public)")
            Darwin.close(serverFd)
            serverFd = -1
            Darwin.unlink(Self.socketPath)
            return
        }

        guard Darwin.listen(serverFd, 8) == 0 else {
            logger.error("MCPServer: listen() failed errno=\(errno) \(String(cString: strerror(errno)), privacy: .public)")
            Darwin.close(serverFd)
            serverFd = -1
            return
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: serverFd, queue: queue)
        source.setEventHandler { [weak self] in self?.acceptConnection() }
        source.setCancelHandler { logger.info("MCPServer: Listener closed") }
        acceptSource = source
        source.activate()
        logger.info("MCPServer: Listening on \(Self.socketPath, privacy: .public)")
    }

    private static let socketMode: mode_t = 0o600
    private static let socketDirectoryMode: mode_t = 0o700

    private func prepareOwnerOnlySocketDirectory() -> Bool {
        let directory = (Self.socketPath as NSString).deletingLastPathComponent
        do {
            try FileManager.default.createDirectory(
                atPath: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: Self.socketDirectoryMode]
            )
        } catch let error as CocoaError {
            logger.error("MCPServer: could not create the socket directory: \(error.localizedDescription, privacy: .public)")
            return false
        } catch {
            logger.error("MCPServer: could not create the socket directory: \(String(describing: error), privacy: .public)")
            return false
        }
        guard Darwin.chmod(directory, Self.socketDirectoryMode) == 0 else {
            logger.error("MCPServer: chmod() of the socket directory failed errno=\(errno) \(String(cString: strerror(errno)), privacy: .public)")
            return false
        }
        return true
    }

    func stop() {
        guard serverFd >= 0 else { return }
        acceptSource?.cancel()
        acceptSource = nil
        Darwin.close(serverFd)
        serverFd = -1
        Darwin.unlink(Self.socketPath)
        for conn in activeConnections.values { conn.closeOnce() }
        activeConnections.removeAll()
    }

    private func acceptConnection() {
        let clientFd = Darwin.accept(serverFd, nil, nil)
        guard clientFd >= 0 else {
            logger.error("MCPServer: accept() failed errno=\(errno) \(String(cString: strerror(errno)), privacy: .public)")
            return
        }
        logger.debug("MCPServer: New connection fd=\(clientFd)")
        let conn = MCPSocketConnection(fd: clientFd, queue: queue, dispatcher: dispatcher) { [weak self] closedFd in
            self?.queue.async { self?.activeConnections.removeValue(forKey: closedFd) }
        }
        activeConnections[clientFd] = conn
        conn.start()
    }
}

// MARK: - MCPSocketConnection

private final class MCPSocketConnection: @unchecked Sendable {
    private let fd: Int32
    private let queue: DispatchQueue
    private let dispatcher: MCPDispatcher
    private var sessionID: UUID?
    private var pendingCommit: MCPSessionCommit?
    private let closeLock = OSAllocatedUnfairLock(initialState: false)
    private let aliveLock = OSAllocatedUnfairLock(initialState: true)
    private let onClosed: @Sendable (Int32) -> Void

    init(fd: Int32, queue: DispatchQueue, dispatcher: MCPDispatcher, onClosed: @escaping @Sendable (Int32) -> Void) {
        self.fd = fd
        self.queue = queue
        self.dispatcher = dispatcher
        self.onClosed = onClosed
    }

    func isAlive() -> Bool {
        aliveLock.withLock { $0 }
    }

    private func markDead() {
        aliveLock.withLock { $0 = false }
    }

    func start() {
        Task.detached(priority: .utility) { [weak self] in
            await self?.run()
        }
    }

    func closeOnce() {
        let alreadyClosed = closeLock.withLock { (state: inout Bool) -> Bool in
            if state { return true }
            state = true
            return false
        }
        guard !alreadyClosed else { return }
        markDead()
        Darwin.close(fd)
        onClosed(fd)
    }

    private func run() async {
        var lineBuffer = Data()

        for await chunk in readStream() {
            lineBuffer.append(chunk)
            while let newlineIdx = lineBuffer.firstIndex(of: UInt8(ascii: "\n")) {
                let lineData = Data(lineBuffer[..<newlineIdx])
                lineBuffer = Data(lineBuffer[lineBuffer.index(after: newlineIdx)...])
                if !lineData.isEmpty {
                    await handleLine(lineData)
                }
            }
        }

        if let id = sessionID {
            await dispatcher.sessionStore.connectionClosed(id)
        }
        closeOnce()
    }

    private func readStream() -> AsyncStream<Data> {
        let capFd = fd
        return AsyncStream { continuation in
            let source = DispatchSource.makeReadSource(fileDescriptor: capFd, queue: queue)
            source.setEventHandler { [weak self] in
                var buf = [UInt8](repeating: 0, count: 4096)
                let n = Darwin.read(capFd, &buf, buf.count)
                if n > 0 {
                    continuation.yield(Data(buf[0..<n]))
                } else if n == 0 {
                    self?.markDead()
                    continuation.finish()
                    source.cancel()
                } else if errno == EINTR || errno == EAGAIN {
                    return  // transient — wait for next readiness notification
                } else {
                    self?.markDead()
                    continuation.finish()
                    source.cancel()
                }
            }
            source.setCancelHandler { continuation.finish() }
            source.resume()
            continuation.onTermination = { _ in source.cancel() }
        }
    }

    private func handleLine(_ data: Data) async {
        let request: MCPRequest
        do {
            request = try JSONDecoder().decode(MCPRequest.self, from: data)
        } catch let error as DecodingError {
            logger.warning("MCPSocketConnection: malformed JSON-RPC on fd=\(self.fd): \(String(describing: error), privacy: .private)")
            sendParseError()
            return
        } catch {
            logger.error("MCPSocketConnection: JSON-RPC decode failed on fd=\(self.fd) with an unexpected error: \(String(describing: error), privacy: .private)")
            sendParseError()
            return
        }

        let outcome = await dispatcher.dispatch(
            request,
            sessionID: sessionID,
            hasPendingCommit: pendingCommit != nil,
            isStillConnected: { [weak self] in self?.isAlive() ?? false },
            closeFn: { [weak self] in self?.closeOnce() }
        )

        if let ns = outcome.newSessionID { sessionID = ns }
        if let pc = outcome.pendingCommit { pendingCommit = pc }

        // JSON-RPC notifications (requests without `id`) MUST NOT receive a
        // response. Sending one causes strict clients to fail schema
        // validation and drop the connection.
        if request.id != nil {
            guard writeAll(encodedLine(for: outcome.response)) else { return }
        }

        if outcome.runPendingCommit, let pc = pendingCommit {
            await pc()
            pendingCommit = nil
        }
    }

    private func sendParseError() {
        let parseError = MCPResponse(error: MCPRPCError(code: -32700, message: "Parse error"), id: nil)
        _ = writeAll(encodedLine(for: parseError))
    }

    private static let internalErrorLine = Data("{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"Internal error\"},\"id\":null}\n".utf8)

    private func encodedLine(for response: MCPResponse) -> Data {
        do {
            var line = try JSONEncoder().encode(response)
            line.append(UInt8(ascii: "\n"))
            return line
        } catch let error as EncodingError {
            logger.error("MCPSocketConnection: response encoding failed on fd=\(self.fd): \(String(describing: error), privacy: .private)")
            return Self.internalErrorLine
        } catch {
            logger.error("MCPSocketConnection: response encoding failed on fd=\(self.fd) with an unexpected error: \(String(describing: error), privacy: .private)")
            return Self.internalErrorLine
        }
    }

    /// Returns `true` if all bytes were written; `false` if the peer closed or
    /// another write error occurred (in which case `closeOnce` has been called).
    private func writeAll(_ data: Data) -> Bool {
        var success = true
        data.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { success = false; return }
            var offset = 0
            while offset < ptr.count {
                let n = Darwin.write(fd, base.advanced(by: offset), ptr.count - offset)
                if n > 0 {
                    offset += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    closeOnce()
                    success = false
                    return
                }
            }
        }
        return success
    }
}
