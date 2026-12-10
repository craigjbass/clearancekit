//
//  FAAPolicy.swift
//  clearancekit
//
//  Created by Craig J. Bass on 16/02/2026.
//

import Foundation

// MARK: - Constants

/// Sentinel team ID used to represent Apple platform binaries.
/// Apple's own binaries carry an empty team ID in the ES audit token;
/// this identifier lets policy rules reference them explicitly.
public let appleTeamID = "apple"

/// Sentinel value displayed when a process has no resolvable code signature —
/// both teamID and signingID are empty.
public let invalidSignature = "<invalid>"

// MARK: - RuleSource

public enum RuleSource: String, Codable, Equatable, Sendable {
    case builtin
    case user
    case mdm
}

// MARK: - Evaluated processes

public struct ProcessFacts: Equatable, Sendable {
    public let processPath: String
    public let teamID: String
    public let signingID: String

    public init(processPath: String, teamID: String, signingID: String) {
        self.processPath = processPath
        self.teamID = teamID
        self.signingID = signingID
    }
}

public enum ResponsibleProcess: Equatable, Sendable {
    case known(ProcessFacts)
    case unknown
}

public enum CheckedProcess: Equatable, Sendable {
    case itself
    case responsible(ProcessFacts)
    case unknownResponsible
}

public enum IdentifiedProcess: Equatable, Sendable {
    case itself
    case responsible(ProcessFacts)

    public var checkedProcess: CheckedProcess {
        switch self {
        case .itself: return .itself
        case .responsible(let facts): return .responsible(facts)
        }
    }
}

public struct PolicySubject: Sendable {
    public let process: ProcessFacts
    public let ancestors: [AncestorInfo]
    public let responsibleProcess: ResponsibleProcess
    public let responsibleAncestors: [AncestorInfo]

    public init(
        process: ProcessFacts,
        ancestors: [AncestorInfo],
        responsibleProcess: ResponsibleProcess,
        responsibleAncestors: [AncestorInfo]
    ) {
        self.process = process
        self.ancestors = ancestors
        self.responsibleProcess = responsibleProcess
        self.responsibleAncestors = responsibleAncestors
    }
}

// MARK: - PolicyDecision

public enum PolicyDecision {
    /// Process is on the global allowlist — bypasses all rules.
    case globallyAllowed
    /// Path not covered by any rule — default allow.
    case noRuleApplies
    /// Covered by a rule and a specific criterion matched.
    case allowed(ruleID: UUID, ruleName: String, ruleSource: RuleSource, matchedCriterion: String, checkedProcess: CheckedProcess)
    /// Covered by a rule but no criterion matched — denied.
    case denied(ruleID: UUID, ruleName: String, ruleSource: RuleSource, allowedCriteria: String, checkedProcess: CheckedProcess)
    /// Jailed process accessed a path within its allowed prefixes.
    case jailAllowed(ruleID: UUID, ruleName: String, matchedPrefix: String)
    /// Jailed process accessed a path outside its allowed prefixes — denied.
    case jailDenied(ruleID: UUID, ruleName: String, allowedPrefixes: [String])
    /// Covered by a rule that allows access only after Touch ID authorization.
    /// The filter must drive the GUI prompt and either open a session or deny.
    /// `additionalSessions` lists the other rules that need Touch ID when one
    /// operation reaches several such rules, for example a directory move.
    case requiresAuthorization(
        ruleID: UUID,
        ruleName: String,
        ruleSource: RuleSource,
        criterion: String,
        sessionDuration: TimeInterval,
        checkedProcess: IdentifiedProcess,
        additionalSessions: [AuthorizationSessionRequirement] = []
    )

    public var isAllowed: Bool {
        switch self {
        case .denied, .jailDenied, .requiresAuthorization: return false
        default: return true
        }
    }

    public var matchedRuleID: UUID? {
        switch self {
        case .allowed(let ruleID, _, _, _, _): return ruleID
        case .denied(let ruleID, _, _, _, _): return ruleID
        case .jailAllowed(let ruleID, _, _): return ruleID
        case .jailDenied(let ruleID, _, _): return ruleID
        case .requiresAuthorization(let ruleID, _, _, _, _, _, _): return ruleID
        default: return nil
        }
    }

    public var jailedRuleID: UUID? {
        switch self {
        case .jailAllowed(let ruleID, _, _): return ruleID
        case .jailDenied(let ruleID, _, _): return ruleID
        default: return nil
        }
    }

    public var policyName: String {
        switch self {
        case .allowed(_, let name, _, _, _): return name
        case .denied(_, let name, _, _, _): return name
        case .jailAllowed(_, let name, _): return name
        case .jailDenied(_, let name, _): return name
        case .requiresAuthorization(_, let name, _, _, _, _, _): return name
        default: return ""
        }
    }

    public var policySource: RuleSource? {
        switch self {
        case .allowed(_, _, let source, _, _): return source
        case .denied(_, _, let source, _, _): return source
        case .requiresAuthorization(_, _, let source, _, _, _, _): return source
        default: return nil
        }
    }

    public var checkedProcess: CheckedProcess {
        switch self {
        case .allowed(_, _, _, _, let checkedProcess): return checkedProcess
        case .denied(_, _, _, _, let checkedProcess): return checkedProcess
        case .requiresAuthorization(_, _, _, _, _, let identifiedProcess, _): return identifiedProcess.checkedProcess
        case .globallyAllowed, .noRuleApplies, .jailAllowed, .jailDenied: return .itself
        }
    }

    public var reason: String {
        switch self {
        case .globallyAllowed:
            return "Globally allowed"
        case .noRuleApplies:
            return "No rule applies — default allow"
        case .allowed(_, _, _, let criterion, _):
            return "Allowed: matched \(criterion)"
        case .denied(_, let ruleName, _, let criteria, _):
            return "Denied by rule \"\(ruleName)\" — allowed: \(criteria)"
        case .jailAllowed(_, let ruleName, let prefix):
            return "Jail \"\(ruleName)\" — allowed: matched prefix \(prefix)"
        case .jailDenied(_, let ruleName, let prefixes):
            return "Denied by jail \"\(ruleName)\" — allowed prefixes: \(prefixes.joined(separator: ", "))"
        case .requiresAuthorization(_, let ruleName, _, let criterion, _, _, _):
            return "Requires Touch ID for rule \"\(ruleName)\" — matched \(criterion)"
        }
    }
}

// MARK: - ProcessSignature

/// A combined process identity in the form `teamID:signingID`.
/// Use `appleTeamID` ("apple") for Apple platform binaries.
/// Use `*` as the signingID to allow any signing ID from that team.
public struct ProcessSignature: Codable, Equatable, Hashable {
    public let teamID: String
    public let signingID: String

    public init(teamID: String, signingID: String) {
        self.teamID = teamID
        self.signingID = signingID
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let string = try container.decode(String.self)
        guard let colonIndex = string.firstIndex(of: ":") else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "ProcessSignature requires teamID:signingID format")
        }
        teamID = String(string[string.startIndex..<colonIndex])
        signingID = String(string[string.index(after: colonIndex)...])
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode("\(teamID):\(signingID)")
    }

    public func matches(resolvedTeamID: String, signingID: String) -> Bool {
        guard teamID == "*" || teamID == resolvedTeamID else { return false }
        return self.signingID == "*" || self.signingID == signingID
    }
}

extension ProcessSignature: CustomStringConvertible {
    public var description: String { "\(teamID):\(signingID)" }

    public var containsWildcard: Bool { teamID == "*" || signingID == "*" }
}

// MARK: - DoubleStarParentMatching

// stopAtDoubleStar keeps the older behaviour for `**` rules: a directory
// below the `**` can be moved or copied without this rule's permission.
public enum DoubleStarParentMatching: String, Codable, Sendable {
    case allNestedDirectories = "all_nested_directories"
    case stopAtDoubleStar = "stop_at_double_star"

    public static func implied(by pattern: String) -> DoubleStarParentMatching {
        patternContainsDoubleStarComponent(pattern) ? .stopAtDoubleStar : .allNestedDirectories
    }
}

public func patternContainsDoubleStarComponent(_ pattern: String) -> Bool {
    pattern.split(separator: "/", omittingEmptySubsequences: true).contains("**")
}

// MARK: - Responsible process checks

public let defaultResponsibleProcessChecks: [ProcessSignature] = [
    ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking"),
    ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent"),
    ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.GPU"),
    ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.CaptivePortal"),
    ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.Development"),
    ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.EnhancedSecurity"),
]

// MARK: - FAARule

public struct FAARule: Identifiable, Codable, Equatable {
    public let id: UUID
    public let protectedPathPrefix: String
    public let source: RuleSource

    public let allowedProcessPaths: [String]
    public var allowedSignatures: [ProcessSignature]
    public let allowedAncestorProcessPaths: [String]
    public var allowedAncestorSignatures: [ProcessSignature]

    /// When true, the rule only fires for write operations. Read-only opens
    /// (and AUTH_READDIR) skip this rule and continue to the next match —
    /// any process may read files under the protected path.
    public let enforceOnWriteOnly: Bool

    /// When true, processes with no real code signature (empty team ID, not a
    /// platform binary) are denied even if they match a wildcard allowedSignatures
    /// entry such as *:*.
    public let requireValidSigning: Bool

    public var authorizedSignatures: [ProcessSignature]
    public let requiresAuthorization: Bool
    public let authorizationSessionDuration: TimeInterval
    public let doubleStarParentMatching: DoubleStarParentMatching
    public var responsibleProcessChecks: [ProcessSignature]

    public var requiresAncestry: Bool {
        !allowedAncestorProcessPaths.isEmpty || !allowedAncestorSignatures.isEmpty
    }

    public init(
        id: UUID = UUID(),
        protectedPathPrefix: String,
        source: RuleSource = .user,
        allowedProcessPaths: [String] = [],
        allowedSignatures: [ProcessSignature] = [],
        allowedAncestorProcessPaths: [String] = [],
        allowedAncestorSignatures: [ProcessSignature] = [],
        enforceOnWriteOnly: Bool = false,
        requireValidSigning: Bool = false,
        authorizedSignatures: [ProcessSignature] = [],
        requiresAuthorization: Bool = false,
        authorizationSessionDuration: TimeInterval = 300,
        doubleStarParentMatching: DoubleStarParentMatching = .allNestedDirectories,
        responsibleProcessChecks: [ProcessSignature] = defaultResponsibleProcessChecks
    ) {
        self.id = id
        self.protectedPathPrefix = protectedPathPrefix
        self.source = source
        self.allowedProcessPaths = allowedProcessPaths
        self.allowedSignatures = allowedSignatures
        self.allowedAncestorProcessPaths = allowedAncestorProcessPaths
        self.allowedAncestorSignatures = allowedAncestorSignatures
        self.enforceOnWriteOnly = enforceOnWriteOnly
        self.requireValidSigning = requireValidSigning
        self.authorizedSignatures = authorizedSignatures
        self.requiresAuthorization = requiresAuthorization
        self.authorizationSessionDuration = authorizationSessionDuration
        self.doubleStarParentMatching = doubleStarParentMatching
        self.responsibleProcessChecks = responsibleProcessChecks
    }

    private enum CodingKeys: String, CodingKey {
        case id, protectedPathPrefix, source, allowedProcessPaths, allowedSignatures,
             allowedAncestorProcessPaths, allowedAncestorSignatures,
             enforceOnWriteOnly, requireValidSigning,
             authorizedSignatures, requiresAuthorization, authorizationSessionDuration, doubleStarParentMatching,
             responsibleProcessChecks
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        protectedPathPrefix = try c.decode(String.self, forKey: .protectedPathPrefix)
        // The encoder omits a field that holds its default, so an absent key
        // decodes to that default. A present key with the wrong type throws.
        source = try c.decodeIfPresent(RuleSource.self, forKey: .source) ?? .user
        allowedProcessPaths = try c.decodeIfPresent([String].self, forKey: .allowedProcessPaths) ?? []
        allowedSignatures = try c.decodeIfPresent([ProcessSignature].self, forKey: .allowedSignatures) ?? []
        allowedAncestorProcessPaths = try c.decodeIfPresent([String].self, forKey: .allowedAncestorProcessPaths) ?? []
        allowedAncestorSignatures = try c.decodeIfPresent([ProcessSignature].self, forKey: .allowedAncestorSignatures) ?? []
        enforceOnWriteOnly = try c.decodeIfPresent(Bool.self, forKey: .enforceOnWriteOnly) ?? false
        requireValidSigning = try c.decodeIfPresent(Bool.self, forKey: .requireValidSigning) ?? false
        authorizedSignatures = try c.decodeIfPresent([ProcessSignature].self, forKey: .authorizedSignatures) ?? []
        requiresAuthorization = try c.decodeIfPresent(Bool.self, forKey: .requiresAuthorization) ?? false
        authorizationSessionDuration = try c.decodeIfPresent(TimeInterval.self, forKey: .authorizationSessionDuration) ?? 300
        doubleStarParentMatching = try c.decodeIfPresent(DoubleStarParentMatching.self, forKey: .doubleStarParentMatching)
            ?? .implied(by: protectedPathPrefix)
        responsibleProcessChecks = try c.decodeIfPresent([ProcessSignature].self, forKey: .responsibleProcessChecks)
            ?? defaultResponsibleProcessChecks
    }

    /// Custom encoder that omits fields when they equal their defaults. This is
    /// load-bearing for `Database.canonicalRulesJSON` signature compatibility:
    /// existing user databases were signed by a build whose FAARule had fewer
    /// fields, so the only way the old signatures still verify after upgrade is
    /// for the canonical JSON of a default-valued rule to remain byte-identical
    /// to the shape it had when originally signed.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(protectedPathPrefix, forKey: .protectedPathPrefix)
        try c.encode(source, forKey: .source)
        try c.encode(allowedProcessPaths, forKey: .allowedProcessPaths)
        try c.encode(allowedSignatures, forKey: .allowedSignatures)
        try c.encode(allowedAncestorProcessPaths, forKey: .allowedAncestorProcessPaths)
        try c.encode(allowedAncestorSignatures, forKey: .allowedAncestorSignatures)
        if enforceOnWriteOnly {
            try c.encode(enforceOnWriteOnly, forKey: .enforceOnWriteOnly)
        }
        if requireValidSigning {
            try c.encode(requireValidSigning, forKey: .requireValidSigning)
        }
        if !authorizedSignatures.isEmpty {
            try c.encode(authorizedSignatures, forKey: .authorizedSignatures)
        }
        if requiresAuthorization {
            try c.encode(requiresAuthorization, forKey: .requiresAuthorization)
        }
        if authorizationSessionDuration != 300 {
            try c.encode(authorizationSessionDuration, forKey: .authorizationSessionDuration)
        }
        if doubleStarParentMatching != .implied(by: protectedPathPrefix) {
            try c.encode(doubleStarParentMatching, forKey: .doubleStarParentMatching)
        }
        if responsibleProcessChecks != defaultResponsibleProcessChecks {
            try c.encode(responsibleProcessChecks, forKey: .responsibleProcessChecks)
        }
    }
}

extension FAARule {
    public func checksResponsibleProcess(of process: ProcessFacts) -> Bool {
        responsibleProcessChecks.contains { $0.matches(resolvedTeamID: process.teamID, signingID: process.signingID) }
    }

    public var usesDoubleStarCompatibilityMode: Bool {
        guard patternContainsDoubleStarComponent(protectedPathPrefix) else { return false }
        switch doubleStarParentMatching {
        case .allNestedDirectories: return false
        case .stopAtDoubleStar: return true
        }
    }
}

// MARK: - Policy

public let clearancekitTeamID = XPCConstants.teamID

public let faaPolicy: [FAARule] = [
    // Protect the policy storage directory. Only processes signed by the
    // clearancekit team may open files under this path — this covers opfilter
    // itself and the GUI app. Any other process (including
    // a compromised user process) is denied at the kernel level before it can
    // read or tamper with the stored rules.
    FAARule(
        id: UUID(uuidString: "5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF")!,
        protectedPathPrefix: "/Library/Application Support/clearancekit",
        source: .builtin,
        allowedSignatures: [ProcessSignature(teamID: clearancekitTeamID, signingID: XPCConstants.serviceName)]
    ),

    // Protect PAM configuration. Writing to /etc/pam.d outside of system
    // software updates is a known persistence technique — malicious PAM modules
    // can intercept every authentication on the machine. Reads are unrestricted.
    FAARule(
        id: UUID(uuidString: "A5816D31-EF55-4B7C-AF20-689D7AC3EF1A")!,
        protectedPathPrefix: "/etc/pam.d",
        source: .builtin,
        allowedSignatures: [
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.installer"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.SoftwareUpdateAgent"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.mdmclient"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.packagekit"),
        ],
        enforceOnWriteOnly: true
    ),
]

// MARK: - Built-in CEL rules

// A WebKit service process opens files for the app that started it, so each
// built-in rule checks the responsible process of a WebKit service process.
private let builtinStorageEvaluation = """
    process.signature in [
        "apple:com.apple.WebKit.Networking",
        "apple:com.apple.WebKit.WebContent",
        "apple:com.apple.WebKit.GPU",
        "apple:com.apple.WebKit.WebContent.CaptivePortal",
        "apple:com.apple.WebKit.WebContent.Development",
        "apple:com.apple.WebKit.WebContent.EnhancedSecurity"
    ]
    ? (responsible == null ? DENY
        : responsible.signature == "\(clearancekitTeamID):\(XPCConstants.serviceName)" ? ALLOW : DENY)
    : process.signature == "\(clearancekitTeamID):\(XPCConstants.serviceName)" ? ALLOW : DENY
    """

private let builtinPAMEvaluation = """
    process.signature in [
        "apple:com.apple.WebKit.Networking",
        "apple:com.apple.WebKit.WebContent",
        "apple:com.apple.WebKit.GPU",
        "apple:com.apple.WebKit.WebContent.CaptivePortal",
        "apple:com.apple.WebKit.WebContent.Development",
        "apple:com.apple.WebKit.WebContent.EnhancedSecurity"
    ]
    ? (responsible == null ? DENY
        : responsible.signature in [
            "apple:com.apple.installer",
            "apple:com.apple.SoftwareUpdateAgent",
            "apple:com.apple.mdmclient",
            "apple:com.apple.packagekit"
        ] ? ALLOW : DENY)
    : process.signature in [
        "apple:com.apple.installer",
        "apple:com.apple.SoftwareUpdateAgent",
        "apple:com.apple.mdmclient",
        "apple:com.apple.packagekit"
    ] ? ALLOW : DENY
    """

/// The built-in rules, in CEL. Each rule keeps the ID of the `faaPolicy` rule
/// that it replaces. `BuiltinCELRulesEquivalenceTests` compares each rule with
/// the translated `faaPolicy` rule on the shared equivalence cases and on every
/// WebKit service process with each responsible process.
let builtinCELRules: [CELRuleDefinition] = [
    CELRuleDefinition(
        id: UUID(uuidString: "5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF")!,
        title: "Protect the ClearanceKit policy storage",
        ruleDescription: "Only the ClearanceKit system extension opens files in the ClearanceKit policy storage folder. Other processes cannot read or change the stored rules.",
        mitreTechniqueIDs: [],
        appliesPath: "/Library/Application Support/clearancekit",
        appliesCondition: nil,
        evaluation: builtinStorageEvaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    ),
    CELRuleDefinition(
        id: UUID(uuidString: "A5816D31-EF55-4B7C-AF20-689D7AC3EF1A")!,
        title: "Protect the PAM configuration",
        ruleDescription: "Only Apple installer, software update and MDM processes write to /etc/pam.d. A malicious PAM module can read every authentication on the Mac. Reads are not restricted.",
        mitreTechniqueIDs: [MITRETechniqueID("T1556.003")!],
        appliesPath: "/etc/pam.d",
        appliesCondition: "access == WRITE",
        evaluation: builtinPAMEvaluation,
        authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
        tests: []
    ),
]

// MARK: - Path matching

/// Returns true if `path` falls within the directory described by `pattern`.
///
/// Supported wildcards:
/// - `*`  matches any characters within a single path component (no `/`)
/// - `**` as a standalone component matches any number of path levels
/// - `?`  matches any single character within a component
///
/// A pattern with no wildcards behaves identically to the original prefix check.
public func pathIsProtected(_ path: String, by pattern: String) -> Bool {
    guard pattern.contains("*") || pattern.contains("?") else {
        let trimmed = pattern.hasSuffix("/") ? String(pattern.dropLast()) : pattern
        guard path.hasPrefix(trimmed) else { return false }
        let rest = path.dropFirst(trimmed.count)
        return rest.isEmpty || rest.hasPrefix("/")
    }
    let pathParts = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
    let patternParts = pattern.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
    return componentPrefixMatches(path: pathParts, pattern: patternParts)
}

private let doubleStarComponent = "**"

/// Decides whether `pattern` matches a leading run of `path` components.
///
/// A table walk replaces backtracking so that repeated `**` components cost
/// O(path components × pattern components) glob checks, not exponential work.
/// `matches[i][j]` is true when `pattern[j...]` matches a prefix of `path[i...]`:
/// an empty pattern suffix matches, an empty path suffix fails any non-empty
/// pattern suffix, and `**` matches when `pattern[(j+1)...]` matches from any `k >= i`.
private func componentPrefixMatches(path: [String], pattern: [String]) -> Bool {
    var table = ComponentMatchTable(pathCount: path.count, patternCount: pattern.count)
    for pathIndex in stride(from: path.count - 1, through: 0, by: -1) {
        table.setMatch(true, pathIndex: pathIndex, patternIndex: pattern.count)
        for patternIndex in stride(from: pattern.count - 1, through: 0, by: -1) {
            let matches = componentMatches(path: path, pattern: pattern, pathIndex: pathIndex, patternIndex: patternIndex, table: table)
            table.setMatch(matches, pathIndex: pathIndex, patternIndex: patternIndex)
        }
    }
    return table.matches(pathIndex: 0, patternIndex: 0)
}

private func componentMatches(path: [String], pattern: [String], pathIndex: Int, patternIndex: Int, table: ComponentMatchTable) -> Bool {
    if pattern[patternIndex] == doubleStarComponent {
        return table.matchesFromAnyLaterPathIndex(pathIndex: pathIndex, patternIndex: patternIndex + 1)
    }
    guard table.matches(pathIndex: pathIndex + 1, patternIndex: patternIndex + 1) else { return false }
    return globMatches(string: path[pathIndex], pattern: pattern[patternIndex])
}

private struct ComponentMatchTable {
    private let rowLength: Int
    private var matchCells: [Bool]
    private var matchesFromHereOnCells: [Bool]

    init(pathCount: Int, patternCount: Int) {
        rowLength = patternCount + 1
        let cellCount = (pathCount + 1) * rowLength
        matchCells = [Bool](repeating: false, count: cellCount)
        matchesFromHereOnCells = [Bool](repeating: false, count: cellCount)
        setMatch(true, pathIndex: pathCount, patternIndex: patternCount)
    }

    func matches(pathIndex: Int, patternIndex: Int) -> Bool {
        matchCells[pathIndex * rowLength + patternIndex]
    }

    func matchesFromAnyLaterPathIndex(pathIndex: Int, patternIndex: Int) -> Bool {
        matchesFromHereOnCells[pathIndex * rowLength + patternIndex]
    }

    mutating func setMatch(_ matches: Bool, pathIndex: Int, patternIndex: Int) {
        let cell = pathIndex * rowLength + patternIndex
        let nextRowCell = cell + rowLength
        let matchesFromLaterRow = nextRowCell < matchesFromHereOnCells.count && matchesFromHereOnCells[nextRowCell]
        matchCells[cell] = matches
        matchesFromHereOnCells[cell] = matches || matchesFromLaterRow
    }
}

public func pathContainsProtectedPaths(_ path: String, by pattern: String, matching: DoubleStarParentMatching) -> Bool {
    let pathParts = path.split(separator: "/", omittingEmptySubsequences: true)
    let patternParts = pattern.split(separator: "/", omittingEmptySubsequences: true)
    for (index, patternHead) in patternParts.enumerated() {
        guard index < pathParts.count else { return true }
        if patternHead == doubleStarComponent { return pathBelowDoubleStarCounts(matching) }
        guard globMatches(string: String(pathParts[index]), pattern: String(patternHead)) else { return false }
    }
    return false
}

private func pathBelowDoubleStarCounts(_ matching: DoubleStarParentMatching) -> Bool {
    switch matching {
    case .allNestedDirectories: return true
    case .stopAtDoubleStar: return false
    }
}

/// Matches a single path component against a glob pattern (`*`, `?` within the component).
///
/// A row-by-row table walk replaces backtracking on `*`, so the cost is
/// O(component length × pattern length) character checks.
func globMatches(string: String, pattern: String) -> Bool {
    if pattern == "*" { return true }
    if !pattern.contains("*") && !pattern.contains("?") { return string == pattern }
    let characters = Array(string)
    let patternCharacters = Array(pattern)
    var matchesFromNextCharacter = [Bool](repeating: false, count: patternCharacters.count + 1)
    matchesFromNextCharacter[patternCharacters.count] = true
    for patternIndex in stride(from: patternCharacters.count - 1, through: 0, by: -1) where patternCharacters[patternIndex] == "*" {
        matchesFromNextCharacter[patternIndex] = matchesFromNextCharacter[patternIndex + 1]
    }
    for characterIndex in stride(from: characters.count - 1, through: 0, by: -1) {
        var matchesFromThisCharacter = [Bool](repeating: false, count: patternCharacters.count + 1)
        for patternIndex in stride(from: patternCharacters.count - 1, through: 0, by: -1) {
            let patternCharacter = patternCharacters[patternIndex]
            switch patternCharacter {
            case "*":
                matchesFromThisCharacter[patternIndex] = matchesFromThisCharacter[patternIndex + 1] || matchesFromNextCharacter[patternIndex]
            case "?":
                matchesFromThisCharacter[patternIndex] = matchesFromNextCharacter[patternIndex + 1]
            default:
                matchesFromThisCharacter[patternIndex] = patternCharacter == characters[characterIndex] && matchesFromNextCharacter[patternIndex + 1]
            }
        }
        matchesFromNextCharacter = matchesFromThisCharacter
    }
    return matchesFromNextCharacter[0]
}

func pathSpecificity(_ pattern: String) -> Int {
    pattern.split(separator: "/", omittingEmptySubsequences: true).count
}

public enum OperationReach {
    case singlePath
    case subtree
}

// MARK: - Policy evaluation

private struct IdentifiedRuleSubject {
    let process: ProcessFacts
    let ancestors: [AncestorInfo]
    let identifiedProcess: IdentifiedProcess
}

private enum RuleSubject {
    case identified(IdentifiedRuleSubject)
    case unknownResponsible
}

private extension PolicySubject {
    func ruleSubject(for rule: FAARule) -> RuleSubject {
        guard rule.checksResponsibleProcess(of: process) else {
            return .identified(IdentifiedRuleSubject(process: process, ancestors: ancestors, identifiedProcess: .itself))
        }
        switch responsibleProcess {
        case .known(let responsibleFacts):
            return .identified(IdentifiedRuleSubject(process: responsibleFacts, ancestors: responsibleAncestors, identifiedProcess: .responsible(responsibleFacts)))
        case .unknown:
            return .unknownResponsible
        }
    }
}

public func checkFAAPolicy(
    rules: [FAARule],
    path: String,
    subject: PolicySubject,
    accessKind: AccessKind
) -> PolicyDecision {
    let matching = rules.enumerated().compactMap { index, rule -> (index: Int, rule: FAARule)? in
        guard pathIsProtected(path, by: rule.protectedPathPrefix) else { return nil }
        return (index, rule)
    }
    let sorted = matching.sorted { lhs, rhs in
        let lhsSpec = pathSpecificity(lhs.rule.protectedPathPrefix)
        let rhsSpec = pathSpecificity(rhs.rule.protectedPathPrefix)
        if lhsSpec != rhsSpec { return lhsSpec > rhsSpec }
        if lhs.rule.enforceOnWriteOnly != rhs.rule.enforceOnWriteOnly { return lhs.rule.enforceOnWriteOnly }
        return lhs.index < rhs.index
    }

    for (_, rule) in sorted {
        if let ruleDecision = decision(for: rule, subject: subject.ruleSubject(for: rule), accessKind: accessKind) {
            return ruleDecision
        }
    }
    return .noRuleApplies
}

private func decision(
    for rule: FAARule,
    subject: RuleSubject,
    accessKind: AccessKind
) -> PolicyDecision? {
    if rule.enforceOnWriteOnly && accessKind == .read { return nil }

    switch subject {
    case .unknownResponsible:
        return .denied(
            ruleID: rule.id,
            ruleName: rule.protectedPathPrefix,
            ruleSource: rule.source,
            allowedCriteria: "known responsible process required",
            checkedProcess: .unknownResponsible
        )
    case .identified(let identifiedSubject):
        return decision(for: rule, identifiedSubject: identifiedSubject)
    }
}

private func decision(
    for rule: FAARule,
    identifiedSubject subject: IdentifiedRuleSubject
) -> PolicyDecision {
    let processPath = subject.process.processPath
    let teamID = subject.process.teamID
    let signingID = subject.process.signingID
    let identifiedProcess = subject.identifiedProcess
    let checkedProcess = identifiedProcess.checkedProcess

    if rule.requireValidSigning && teamID.isEmpty {
        return .denied(
            ruleID: rule.id,
            ruleName: rule.protectedPathPrefix,
            ruleSource: rule.source,
            allowedCriteria: "valid code signature required",
            checkedProcess: checkedProcess
        )
    }

    if !rule.allowedProcessPaths.isEmpty && rule.allowedProcessPaths.contains(processPath) {
        return .allowed(ruleID: rule.id, ruleName: rule.protectedPathPrefix, ruleSource: rule.source, matchedCriterion: "process path \(processPath)", checkedProcess: checkedProcess)
    }

    if !rule.allowedSignatures.isEmpty,
       let match = rule.allowedSignatures.first(where: { $0.matches(resolvedTeamID: teamID, signingID: signingID) }) {
        return .allowed(ruleID: rule.id, ruleName: rule.protectedPathPrefix, ruleSource: rule.source, matchedCriterion: "identity \(match)", checkedProcess: checkedProcess)
    }

    if !rule.authorizedSignatures.isEmpty,
       rule.authorizedSignatures.contains(where: { $0.matches(resolvedTeamID: teamID, signingID: signingID) }) {
        return .requiresAuthorization(
            ruleID: rule.id,
            ruleName: rule.protectedPathPrefix,
            ruleSource: rule.source,
            criterion: "authorizedSignature",
            sessionDuration: rule.authorizationSessionDuration,
            checkedProcess: identifiedProcess
        )
    }

    if rule.requiresAuthorization && !teamID.isEmpty {
        return .requiresAuthorization(
            ruleID: rule.id,
            ruleName: rule.protectedPathPrefix,
            ruleSource: rule.source,
            criterion: "requiresAuthorization",
            sessionDuration: rule.authorizationSessionDuration,
            checkedProcess: identifiedProcess
        )
    }

    if !rule.allowedAncestorProcessPaths.isEmpty {
        if let match = subject.ancestors.first(where: { rule.allowedAncestorProcessPaths.contains($0.path) }) {
            return .allowed(ruleID: rule.id, ruleName: rule.protectedPathPrefix, ruleSource: rule.source, matchedCriterion: "ancestor process path \(match.path)", checkedProcess: checkedProcess)
        }
    }

    if !rule.allowedAncestorSignatures.isEmpty {
        for ancestor in subject.ancestors {
            if let match = rule.allowedAncestorSignatures.first(where: { $0.matches(resolvedTeamID: ancestor.teamID, signingID: ancestor.signingID) }) {
                return .allowed(ruleID: rule.id, ruleName: rule.protectedPathPrefix, ruleSource: rule.source, matchedCriterion: "ancestor identity \(match) (\(ancestor.path))", checkedProcess: checkedProcess)
            }
        }
    }

    var criteria: [String] = []
    if !rule.allowedProcessPaths.isEmpty {
        criteria.append("process paths: \(rule.allowedProcessPaths.joined(separator: ", "))")
    }
    if !rule.allowedSignatures.isEmpty {
        criteria.append("signatures: \(rule.allowedSignatures.map(\.description).joined(separator: ", "))")
    }
    if !rule.allowedAncestorProcessPaths.isEmpty {
        criteria.append("ancestor paths: \(rule.allowedAncestorProcessPaths.joined(separator: ", "))")
    }
    if !rule.allowedAncestorSignatures.isEmpty {
        criteria.append("ancestor signatures: \(rule.allowedAncestorSignatures.map(\.description).joined(separator: ", "))")
    }
    return .denied(ruleID: rule.id, ruleName: rule.protectedPathPrefix, ruleSource: rule.source, allowedCriteria: criteria.joined(separator: "; "), checkedProcess: checkedProcess)
}

private enum AncestryNeed {
    case processAncestors
    case responsibleAncestors
}

private func ancestryNeeds(rules: [FAARule], path: String, process: ProcessFacts, responsibleProcess: ResponsibleProcess) -> Set<AncestryNeed> {
    let protectingRulesThatNeedAncestry = rules.filter { pathIsProtected(path, by: $0.protectedPathPrefix) && $0.requiresAncestry }
    return Set(protectingRulesThatNeedAncestry.compactMap { rule in
        guard rule.checksResponsibleProcess(of: process) else { return .processAncestors }
        return responsibleAncestryNeed(for: responsibleProcess)
    })
}

private func responsibleAncestryNeed(for responsibleProcess: ResponsibleProcess) -> AncestryNeed? {
    switch responsibleProcess {
    case .known: return .responsibleAncestors
    case .unknown: return nil
    }
}

/// Evaluates FAA policy rules against a file-access request.
///
/// Ancestry data is fetched lazily. Each provider is called at most once, and only when a
/// protecting rule needs ancestry for the process that provider describes. Rules that can be
/// resolved by process path or code signature alone never trigger a provider.
public func checkFAAPolicy(
    rules: [FAARule],
    path: String,
    process: ProcessFacts,
    responsibleProcess: ResponsibleProcess,
    accessKind: AccessKind,
    ancestryProvider: @Sendable () async -> [AncestorInfo],
    responsibleAncestryProvider: @Sendable () async -> [AncestorInfo]
) async -> PolicyDecision {
    let needs = ancestryNeeds(rules: rules, path: path, process: process, responsibleProcess: responsibleProcess)
    let ancestors = needs.contains(.processAncestors) ? await ancestryProvider() : []
    let responsibleAncestors = needs.contains(.responsibleAncestors) ? await responsibleAncestryProvider() : []
    let subject = PolicySubject(
        process: process,
        ancestors: ancestors,
        responsibleProcess: responsibleProcess,
        responsibleAncestors: responsibleAncestors
    )
    return checkFAAPolicy(rules: rules, path: path, subject: subject, accessKind: accessKind)
}

public func checkFAAPolicy(
    rules: [FAARule],
    path: String,
    secondaryPath: String?,
    reach: OperationReach,
    subject: PolicySubject,
    accessKind: AccessKind
) -> PolicyDecision {
    let primaryDecision = checkFAAPolicy(rules: rules, path: path, reach: reach, subject: subject, accessKind: accessKind)
    guard let secondaryPath else { return primaryDecision }
    let secondaryDecision = checkFAAPolicy(rules: rules, path: secondaryPath, reach: reach, subject: subject, accessKind: accessKind)
    return moreRestrictiveDecision(primaryDecision, secondaryDecision)
}

private func checkFAAPolicy(
    rules: [FAARule],
    path: String,
    reach: OperationReach,
    subject: PolicySubject,
    accessKind: AccessKind
) -> PolicyDecision {
    let pathDecision = checkFAAPolicy(rules: rules, path: path, subject: subject, accessKind: accessKind)
    switch reach {
    case .singlePath:
        return pathDecision
    case .subtree:
        let rulesBeneathDecision = checkRulesBeneath(path, rules: rules, subject: subject)
        return moreRestrictiveDecision(pathDecision, rulesBeneathDecision)
    }
}

// Moving or copying a directory moves or copies everything inside it, so the
// operation is a write to every protected path beneath — the Santa model.
private func checkRulesBeneath(
    _ path: String,
    rules: [FAARule],
    subject: PolicySubject
) -> PolicyDecision {
    let decisions = rules
        .filter { pathContainsProtectedPaths(path, by: $0.protectedPathPrefix, matching: $0.doubleStarParentMatching) }
        .compactMap { decision(for: $0, subject: subject.ruleSubject(for: $0), accessKind: .write) }
    guard let firstDecision = decisions.first else { return .noRuleApplies }
    return decisions.dropFirst().reduce(firstDecision, moreRestrictiveDecision)
}

public func moreRestrictiveDecision(_ lhs: PolicyDecision, _ rhs: PolicyDecision) -> PolicyDecision {
    if lhs.isDenial { return lhs }
    if rhs.isDenial { return rhs }
    if !lhs.isAllowed { return lhs.requiringSessions(of: rhs) }
    if !rhs.isAllowed { return rhs }
    return lhs
}

private extension PolicyDecision {
    // One Touch ID approval must not cover a rule that it does not name, so a
    // combined decision keeps the sessions of both decisions.
    func requiringSessions(of other: PolicyDecision) -> PolicyDecision {
        guard case .requiresAuthorization(let ruleID, let ruleName, let ruleSource, let criterion, let sessionDuration, let checkedProcess, _) = self else { return self }
        let known = authorizationSessions
        let added = other.authorizationSessions.filter { requirement in
            !known.contains { $0.rulePrefix == requirement.rulePrefix }
        }
        return .requiresAuthorization(
            ruleID: ruleID,
            ruleName: ruleName,
            ruleSource: ruleSource,
            criterion: criterion,
            sessionDuration: sessionDuration,
            checkedProcess: checkedProcess,
            additionalSessions: Array(known.dropFirst()) + added
        )
    }
}

private extension PolicyDecision {
    var isDenial: Bool {
        switch self {
        case .denied, .jailDenied: return true
        case .globallyAllowed, .noRuleApplies, .allowed, .jailAllowed, .requiresAuthorization: return false
        }
    }
}

public struct AuthorizationSessionRequirement: Equatable, Sendable {
    public let rulePrefix: String
    public let sessionDuration: TimeInterval

    public init(rulePrefix: String, sessionDuration: TimeInterval) {
        self.rulePrefix = rulePrefix
        self.sessionDuration = sessionDuration
    }
}

public extension PolicyDecision {
    /// Every Touch ID session the operation needs. Empty when the decision does
    /// not need Touch ID.
    var authorizationSessions: [AuthorizationSessionRequirement] {
        guard case .requiresAuthorization(_, let ruleName, _, _, let sessionDuration, _, let additionalSessions) = self else { return [] }
        return [AuthorizationSessionRequirement(rulePrefix: ruleName, sessionDuration: sessionDuration)] + additionalSessions
    }
}

// MARK: - Path classification

public enum PathRuleClassification {
    /// No rule covers this path — default allow, no dwelling needed.
    case noRuleApplies
    /// The matching rule has only process-level criteria — can evaluate immediately.
    case processLevelOnly(matchingRule: FAARule)
    /// The matching rule requires ancestry data — must dwell for process tree.
    case ancestryRequired(matchingRule: FAARule)
}

/// Classifies a file path against the rule set to determine whether ancestry
/// data is needed before evaluating access. Uses first-match-wins semantics,
/// matching `checkFAAPolicy`.
public func classifyPath(_ path: String, rules: [FAARule]) -> PathRuleClassification {
    let matching = rules.filter { pathIsProtected(path, by: $0.protectedPathPrefix) }
    guard let first = matching.first else { return .noRuleApplies }
    if matching.contains(where: \.requiresAncestry) {
        return .ancestryRequired(matchingRule: first)
    }
    return .processLevelOnly(matchingRule: first)
}

public func classifyPaths(_ path: String, secondaryPath: String?, reach: OperationReach, rules: [FAARule]) -> PathRuleClassification {
    let primaryClassification = classifyPath(path, reach: reach, rules: rules)
    guard let secondaryPath else { return primaryClassification }
    let secondaryClassification = classifyPath(secondaryPath, reach: reach, rules: rules)
    return moreRestrictive(primaryClassification, secondaryClassification)
}

private func classifyPath(_ path: String, reach: OperationReach, rules: [FAARule]) -> PathRuleClassification {
    let matching = rules.filter { ruleApplies($0, to: path, reach: reach) }
    guard let first = matching.first else { return .noRuleApplies }
    if matching.contains(where: \.requiresAncestry) {
        return .ancestryRequired(matchingRule: first)
    }
    return .processLevelOnly(matchingRule: first)
}

private func ruleApplies(_ rule: FAARule, to path: String, reach: OperationReach) -> Bool {
    if pathIsProtected(path, by: rule.protectedPathPrefix) { return true }
    switch reach {
    case .singlePath: return false
    case .subtree: return pathContainsProtectedPaths(path, by: rule.protectedPathPrefix, matching: rule.doubleStarParentMatching)
    }
}

private func moreRestrictive(_ lhs: PathRuleClassification, _ rhs: PathRuleClassification) -> PathRuleClassification {
    switch (lhs, rhs) {
    case (.ancestryRequired, _): return lhs
    case (_, .ancestryRequired): return rhs
    case (.processLevelOnly, _): return lhs
    case (_, .processLevelOnly): return rhs
    default: return .noRuleApplies
    }
}

// MARK: - Unified access evaluation

public func evaluateAccess(
    rules: [FAARule],
    allowlist: [AllowlistEntry],
    ancestorAllowlist: [AncestorAllowlistEntry] = [],
    path: String,
    secondaryPath: String? = nil,
    reach: OperationReach,
    subject: PolicySubject,
    accessKind: AccessKind
) -> PolicyDecision {
    let process = subject.process
    if isGloballyAllowed(allowlist: allowlist, processPath: process.processPath, signingID: process.signingID, teamID: process.teamID) {
        return .globallyAllowed
    }

    if !ancestorAllowlist.isEmpty {
        if isGloballyAllowedByAncestry(ancestorAllowlist: ancestorAllowlist, ancestors: subject.ancestors) {
            return .globallyAllowed
        }
    }

    return checkFAAPolicy(rules: rules, path: path, secondaryPath: secondaryPath, reach: reach, subject: subject, accessKind: accessKind)
}

public func evaluateAccess(
    rules: [FAARule],
    allowlist: [AllowlistEntry],
    ancestorAllowlist: [AncestorAllowlistEntry] = [],
    path: String,
    process: ProcessFacts,
    responsibleProcess: ResponsibleProcess,
    accessKind: AccessKind,
    ancestryProvider: @Sendable () async -> [AncestorInfo],
    responsibleAncestryProvider: @Sendable () async -> [AncestorInfo]
) async -> PolicyDecision {
    if isGloballyAllowed(allowlist: allowlist, processPath: process.processPath, signingID: process.signingID, teamID: process.teamID) {
        return .globallyAllowed
    }

    let needs = ancestryNeeds(rules: rules, path: path, process: process, responsibleProcess: responsibleProcess)
    let needsProcessAncestors = !ancestorAllowlist.isEmpty || needs.contains(.processAncestors)
    let ancestors = needsProcessAncestors ? await ancestryProvider() : []
    let responsibleAncestors = needs.contains(.responsibleAncestors) ? await responsibleAncestryProvider() : []
    let subject = PolicySubject(
        process: process,
        ancestors: ancestors,
        responsibleProcess: responsibleProcess,
        responsibleAncestors: responsibleAncestors
    )

    return evaluateAccess(rules: rules, allowlist: allowlist, ancestorAllowlist: ancestorAllowlist, path: path, reach: .singlePath, subject: subject, accessKind: accessKind)
}
