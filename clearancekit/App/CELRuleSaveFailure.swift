//
//  CELRuleSaveFailure.swift
//  clearancekit
//

import Foundation

enum CELRuleSaveFailure: LocalizedError, Equatable {
    case duplicateID
    case ruleNotFound
    case invalidPayload
    case notConfigured
    case reservedRuleID
    case rejected(field: String, message: String)

    var errorDescription: String? {
        switch self {
        case .duplicateID:
            return "A rule with this ID already exists, so the rule was not saved. Give the new rule a different ID."
        case .ruleNotFound:
            return "This rule no longer exists, so nothing was changed. The rule may have been removed."
        case .invalidPayload:
            return "The system extension could not read the rule, so it was not saved."
        case .notConfigured:
            return "The system extension is still starting, so the rule was not saved. Try again in a moment."
        case .reservedRuleID:
            return "This ID belongs to a built-in rule."
        case .rejected(let field, let message):
            return "The system extension could not compile this rule, so it was not saved. \(field): \(message)"
        }
    }

    static func alertTitle(for error: Error?) -> String {
        guard error is CELRuleSaveFailure else { return PolicyServiceError.alertTitle(for: error) }
        return "Rule Not Saved"
    }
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
        case .reservedRuleID:
            throw CELRuleSaveFailure.reservedRuleID
        case .rejected:
            guard let field, let errorText else { throw PolicyServiceError.transportFailure }
            throw CELRuleSaveFailure.rejected(field: field, message: errorText)
        }
    }
}
