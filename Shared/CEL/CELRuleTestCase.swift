import Foundation

enum CELRuleTestAccess: String, Equatable, Sendable, Codable {
    case read
    case write
}

enum CELRuleTestOutcome: String, Equatable, Sendable, Codable {
    case allow
    case deny
    case requireAuthorization
    case notApplicable
}

struct CELRuleTestEvent: Equatable, Sendable, Codable {
    let path: String
    let access: CELRuleTestAccess
    let operation: FileOperation
}

struct CELRuleTestAncestor: Equatable, Sendable, Codable {
    let path: String
    let teamID: String
    let signingID: String
}

struct CELRuleTestProcess: Equatable, Sendable, Codable {
    let path: String
    let teamID: String
    let signingID: String
    let ancestors: [CELRuleTestAncestor]

    private enum CodingKeys: String, CodingKey {
        case path
        case teamID
        case signingID
        case ancestors
    }

    init(path: String, teamID: String, signingID: String, ancestors: [CELRuleTestAncestor]) {
        self.path = path
        self.teamID = teamID
        self.signingID = signingID
        self.ancestors = ancestors
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        path = try container.decode(String.self, forKey: .path)
        teamID = try container.decode(String.self, forKey: .teamID)
        signingID = try container.decode(String.self, forKey: .signingID)
        // AR-17 named default: a process with no ancestors can leave out the ancestors key.
        ancestors = try container.decodeIfPresent([CELRuleTestAncestor].self, forKey: .ancestors) ?? []
    }
}

struct CELRuleTestCase: Equatable, Sendable, Codable {
    let name: String?
    let event: CELRuleTestEvent
    let process: CELRuleTestProcess
    let responsible: CELRuleTestProcess?
    let expected: CELRuleTestOutcome
}
