//
//  NSXPCConnection+ClientProxy.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "client-delivery")

extension NSXPCConnection {
    func clientProxy(for operation: String) -> ClientProtocol? {
        let proxy = remoteObjectProxyWithErrorHandler { error in
            logger.error("XPC delivery failed: \(operation, privacy: .public) did not reach the GUI client: \(String(describing: error), privacy: .private)")
        }
        guard let clientProxy = proxy as? ClientProtocol else {
            logger.fault("XPC delivery failed: \(operation, privacy: .public) — the remote object proxy does not conform to ClientProtocol")
            return nil
        }
        return clientProxy
    }
}
