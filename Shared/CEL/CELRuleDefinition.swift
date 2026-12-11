import Foundation

struct MITRETechniqueID: Hashable, Sendable, Codable {
    private static let prefix: Character = "T"
    private static let subTechniqueSeparator: Character = "."
    private static let techniqueDigitCount = 4
    private static let subTechniqueDigitCount = 3

    let identifier: String

    init?(_ identifier: String) {
        guard Self.isWellFormed(identifier) else { return nil }
        self.identifier = identifier
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let text = try container.decode(String.self)
        guard let techniqueID = MITRETechniqueID(text) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "\"\(text)\" is not a MITRE ATT&CK technique ID")
        }
        self = techniqueID
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(identifier)
    }

    private static func isWellFormed(_ identifier: String) -> Bool {
        guard identifier.first == prefix else { return false }
        let parts = identifier.dropFirst().split(separator: subTechniqueSeparator, omittingEmptySubsequences: false)
        switch parts.count {
        case 1:
            return isDigits(parts[0], count: techniqueDigitCount)
        case 2:
            return isDigits(parts[0], count: techniqueDigitCount) && isDigits(parts[1], count: subTechniqueDigitCount)
        default:
            return false
        }
    }

    private static func isDigits(_ text: Substring, count: Int) -> Bool {
        text.count == count && text.allSatisfy { $0.isASCII && $0.isNumber }
    }
}

/// Says why an applies condition that arrived in the rule source is not usable
/// as CEL text. A rule with an issue fails closed when it compiles.
enum CELAppliesConditionIssue: String, Equatable, Sendable, Codable {
    case notText
}

struct CELRuleDefinition: Equatable, Sendable, Codable {
    static let defaultAuthorizationSessionDuration: TimeInterval = 300

    let id: UUID
    let title: String
    let ruleDescription: String
    let mitreTechniqueIDs: [MITRETechniqueID]
    let appliesPath: String
    let appliesCondition: String?
    let evaluation: String
    let authorizationSessionDuration: TimeInterval
    let doubleStarParentMatching: DoubleStarParentMatching
    let appliesConditionIssue: CELAppliesConditionIssue?
    let tests: [CELRuleTestCase]

    private enum CodingKeys: String, CodingKey {
        case id
        case title
        case ruleDescription
        case mitreTechniqueIDs
        case appliesPath
        case appliesCondition
        case evaluation
        case authorizationSessionDuration
        case doubleStarParentMatching
        case appliesConditionIssue
        case tests
    }

    init(
        id: UUID,
        title: String,
        ruleDescription: String,
        mitreTechniqueIDs: [MITRETechniqueID],
        appliesPath: String,
        appliesCondition: String?,
        evaluation: String,
        authorizationSessionDuration: TimeInterval,
        doubleStarParentMatching: DoubleStarParentMatching = .allNestedDirectories,
        tests: [CELRuleTestCase]
    ) {
        self.id = id
        self.title = title
        self.ruleDescription = ruleDescription
        self.mitreTechniqueIDs = mitreTechniqueIDs
        self.appliesPath = appliesPath
        self.appliesCondition = appliesCondition
        self.evaluation = evaluation
        self.authorizationSessionDuration = authorizationSessionDuration
        self.doubleStarParentMatching = doubleStarParentMatching
        self.appliesConditionIssue = nil
        self.tests = tests
    }

    private init(_ definition: CELRuleDefinition, appliesConditionIssue: CELAppliesConditionIssue) {
        self.id = definition.id
        self.title = definition.title
        self.ruleDescription = definition.ruleDescription
        self.mitreTechniqueIDs = definition.mitreTechniqueIDs
        self.appliesPath = definition.appliesPath
        self.appliesCondition = definition.appliesCondition
        self.evaluation = definition.evaluation
        self.authorizationSessionDuration = definition.authorizationSessionDuration
        self.doubleStarParentMatching = definition.doubleStarParentMatching
        self.appliesConditionIssue = appliesConditionIssue
        self.tests = definition.tests
    }

    var usesDoubleStarCompatibilityMode: Bool {
        guard patternContainsDoubleStarComponent(appliesPath) else { return false }
        switch doubleStarParentMatching {
        case .allNestedDirectories: return false
        case .stopAtDoubleStar: return true
        }
    }

    func withAppliesConditionIssue(_ issue: CELAppliesConditionIssue) -> CELRuleDefinition {
        CELRuleDefinition(self, appliesConditionIssue: issue)
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        title = try container.decode(String.self, forKey: .title)
        ruleDescription = try container.decode(String.self, forKey: .ruleDescription)
        mitreTechniqueIDs = try container.decode([MITRETechniqueID].self, forKey: .mitreTechniqueIDs)
        appliesPath = try container.decode(String.self, forKey: .appliesPath)
        appliesCondition = try container.decodeIfPresent(String.self, forKey: .appliesCondition)
        evaluation = try container.decode(String.self, forKey: .evaluation)
        authorizationSessionDuration = try container.decode(TimeInterval.self, forKey: .authorizationSessionDuration)
        // AR-16: a row stored before this field, and an older app or opfilter, send no double-star key.
        doubleStarParentMatching = try container.decodeIfPresent(DoubleStarParentMatching.self, forKey: .doubleStarParentMatching) ?? .allNestedDirectories
        appliesConditionIssue = try container.decodeIfPresent(CELAppliesConditionIssue.self, forKey: .appliesConditionIssue)
        // AR-16: an older app or opfilter, and a row stored before this field, send no tests key.
        tests = try container.decodeIfPresent([CELRuleTestCase].self, forKey: .tests) ?? []
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(title, forKey: .title)
        try container.encode(ruleDescription, forKey: .ruleDescription)
        try container.encode(mitreTechniqueIDs, forKey: .mitreTechniqueIDs)
        try container.encode(appliesPath, forKey: .appliesPath)
        try container.encodeIfPresent(appliesCondition, forKey: .appliesCondition)
        try container.encode(evaluation, forKey: .evaluation)
        try container.encode(authorizationSessionDuration, forKey: .authorizationSessionDuration)
        // Rows signed before this field keep their bytes: only the non-default mode is written.
        switch doubleStarParentMatching {
        case .allNestedDirectories: break
        case .stopAtDoubleStar: try container.encode(doubleStarParentMatching, forKey: .doubleStarParentMatching)
        }
        try container.encodeIfPresent(appliesConditionIssue, forKey: .appliesConditionIssue)
        if !tests.isEmpty {
            try container.encode(tests, forKey: .tests)
        }
    }
}

extension CELRuleDefinition {
    /// The MDM parser skips a rule with no title. A title of only white space
    /// shows as no title. The save path, the rule editor and the policy import
    /// refuse such a rule, so an exported profile never loses it.
    static func isBlankTitle(_ title: String) -> Bool {
        title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var hasBlankTitle: Bool {
        Self.isBlankTitle(title)
    }
}
