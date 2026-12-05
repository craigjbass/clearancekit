//
//  XPCPayloadDecoder.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "xpc-payload")

enum XPCPayloadDecoder {
    static func decode<Payload: Decodable>(_ type: Payload.Type, from payload: NSData, operation: String) -> Payload? {
        do {
            return try JSONDecoder().decode(type, from: payload as Data)
        } catch let error as DecodingError {
            logger.error("XPCServer: \(operation, privacy: .public) rejected — the payload does not decode as \(String(describing: type), privacy: .public): \(String(describing: error), privacy: .private)")
            return nil
        } catch {
            logger.fault("XPCServer: \(operation, privacy: .public) rejected — JSONDecoder failed with an error that is not a DecodingError: \(String(describing: error), privacy: .private)")
            return nil
        }
    }
}
