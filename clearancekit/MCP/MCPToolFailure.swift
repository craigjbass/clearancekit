//
//  MCPToolFailure.swift
//  clearancekit
//
//  The declared failures of the MCP tools, and the text the agent reads for each one.
//

import Foundation

enum MCPToolFailure: Error, Equatable {
    case missingParameter(MCPParameter)
    case wrongParameterType(MCPParameter, expected: MCPParameterType, received: String)
    case unknownParameter(String, accepted: [MCPParameter])
    case malformedUUID(MCPParameter, received: String)
    case malformedSignature(MCPParameter, entry: String)
    case limitOutOfRange(requested: Int)
    case userRuleNotFound(UUID)
    case invalidRuleJSON(CELRuleJSONError)
    case ruleTestsFailed([String])
    case allowRiskNotAcknowledged(AllowRisk)
    case ruleNotSaved(CELRuleSaveFailure)
    case quietEntryWithoutTarget
    case quietEntryWithBothTargets
    case wildcardQuietSignature(ProcessSignature)
    case relativeQuietProcessPath(String)
    case processAlreadyQuieted(QuietListEntry)
    case userQuietEntryNotFound(UUID)
    case quietListToolsDisabled
    case authenticationFailed
    case writeNotSaved(PolicyServiceError)
    case ruleListUnavailable(CELRuleListUnavailability)

    var message: String {
        switch self {
        case .missingParameter(let parameter):
            return "Missing required parameter: \(parameter.rawValue)."
        case .wrongParameterType(let parameter, let expected, let received):
            return "Invalid parameter \(parameter.rawValue): expected \(expected.rawValue), got \(received)."
        case .unknownParameter(let name, let accepted):
            return "Unknown parameter: \(name). This tool takes only: \(accepted.map(\.rawValue).joined(separator: ", "))."
        case .malformedUUID(let parameter, let received):
            return "Invalid parameter \(parameter.rawValue): \"\(received)\" is not a UUID."
        case .malformedSignature(let parameter, let entry):
            return "Invalid parameter \(parameter.rawValue): \"\(entry)\" is not a signature. Expected \"teamID:signingID\"."
        case .limitOutOfRange(let requested):
            return "Invalid parameter \(MCPParameter.limit.rawValue): must be between \(MCPListLimit.allowedRange.lowerBound) and \(MCPListLimit.allowedRange.upperBound), got \(requested)."
        case .userRuleNotFound(let id):
            return "No user rule with id \(id.uuidString). Only user rules can be changed through MCP."
        case .invalidRuleJSON(let error):
            return "The rule was not saved. The rule JSON is not valid: \(CELRuleJSONErrorText.message(for: error))"
        case .ruleTestsFailed(let failedTestLines):
            return "The rule was not saved. These test cases in the rule failed: \(failedTestLines.joined(separator: " "))"
        case .allowRiskNotAcknowledged(let risk):
            return "The rule was not saved. It allows \(risk.subject). \(AllowRiskCopy.body(for: risk)) To save the rule anyway, call the tool again with \(MCPParameter.acknowledgeAllowRisk.rawValue): true."
        case .ruleNotSaved(let failure):
            return Self.ruleNotSavedMessage(failure)
        case .quietEntryWithoutTarget:
            return "The entry was not saved. Pass \(MCPParameter.signature.rawValue) or \(MCPParameter.processPath.rawValue)."
        case .quietEntryWithBothTargets:
            return "The entry was not saved. Pass \(MCPParameter.signature.rawValue) or \(MCPParameter.processPath.rawValue), not both."
        case .wildcardQuietSignature(let signature):
            return "The entry was not saved. The \(MCPParameter.signature.rawValue) \"\(signature.description)\" contains a wildcard. List each process by team ID and signing ID."
        case .relativeQuietProcessPath(let path):
            return "The entry was not saved. \(MCPParameter.processPath.rawValue) \"\(path)\" is not an absolute path."
        case .processAlreadyQuieted(let entry):
            return "The entry was not saved. The quiet list entry \(entry.id.uuidString) already quiets this process."
        case .userQuietEntryNotFound(let id):
            return "No user quiet entry with id \(id.uuidString). Only user quiet entries can be changed through MCP."
        case .quietListToolsDisabled:
            return "The quiet list tools are turned off. Only the user can turn them on, in ClearanceKit Setup."
        case .authenticationFailed:
            return "The change was not saved. The user did not confirm it with Touch ID or the password."
        case .writeNotSaved(let failure):
            return Self.writeNotSavedMessage(failure)
        case .ruleListUnavailable(let reason):
            return Self.ruleListUnavailableMessage(reason)
        }
    }

    private static func ruleListUnavailableMessage(_ reason: CELRuleListUnavailability) -> String {
        switch reason {
        case .awaitingFirstState:
            return "The rules are not known yet. ClearanceKit has not received the rule list from its system extension. Try again in a moment."
        case .serviceBuildNotConfirmed:
            return "The rules are not known. The system extension is not confirmed as the same version as ClearanceKit. Update or reactivate the system extension."
        }
    }

    private static func ruleNotSavedMessage(_ failure: CELRuleSaveFailure) -> String {
        switch failure {
        case .duplicateID:
            return "The rule was not saved. A rule with this ID already exists. Use a new UUID for the id, or call update_rule to change a user rule."
        case .ruleNotFound:
            return "The rule was not saved. The rule no longer exists. Call list_rules to see the current rules."
        case .invalidPayload:
            return "The rule was not saved. The system extension could not read the rule."
        case .notConfigured:
            return "The rule was not saved. The system extension is still starting. Try again in a moment."
        case .reservedRuleID:
            return "This ID belongs to a built-in rule."
        case .rejected(let field, let message):
            return "The rule was not saved. The system extension could not compile the rule. \(field): \(message)"
        }
    }

    private static func writeNotSavedMessage(_ failure: PolicyServiceError) -> String {
        switch failure {
        case .notConnected:
            return "The change was not saved. ClearanceKit is not connected to its system extension."
        case .encodingFailed:
            return "The change was not saved. ClearanceKit could not encode the change for its system extension."
        case .rejectedByService:
            return "The change was not saved. The system extension did not accept the change. The rule may already exist, or the system extension may still be starting."
        case .transportFailure:
            return "The connection to the system extension failed before it confirmed the change. The change may or may not be saved. Call list_rules to check."
        case .serviceBuildNotConfirmed:
            return "The change was not sent. The system extension is not confirmed as the same version as ClearanceKit."
        }
    }
}
