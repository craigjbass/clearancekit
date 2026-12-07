//
//  CELRuleSaveFailure.swift
//  clearancekit
//

import Foundation

enum CELRuleSaveFailure: Error, Equatable {
    case duplicateID
    case ruleNotFound
    case invalidPayload
    case notConfigured
    case rejected(field: String, message: String)
}

extension CELRuleSaveOutcome {
    /// Throws when opfilter did not apply the save. A rejection without a field
    /// or a message means opfilter sent a malformed reply.
    func requireSaved() throws {
        switch kind {
        case .saved:
            return
        case .duplicateID:
            throw CELRuleSaveFailure.duplicateID
        case .ruleNotFound:
            throw CELRuleSaveFailure.ruleNotFound
        case .invalidPayload:
            throw CELRuleSaveFailure.invalidPayload
        case .notConfigured:
            throw CELRuleSaveFailure.notConfigured
        case .rejected:
            guard let field, let errorText else { throw PolicyServiceError.transportFailure }
            throw CELRuleSaveFailure.rejected(field: field, message: errorText)
        }
    }
}
