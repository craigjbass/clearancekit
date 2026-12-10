//
//  CELRuleXPCTypes.swift
//
//  The CEL rule payloads that cross the XPC boundary. The rule lists travel as
//  the internal Codable JSON of the domain types; the user-facing JSON rule
//  format stays in the app.
//

import Foundation

public enum CELRuleSaveOutcomeKind: String {
    case saved
    case duplicateID
    case ruleNotFound
    case invalidPayload
    case rejected
    case notConfigured
    case reservedRuleID
}

@objc(CELRuleSaveOutcome)
public final class CELRuleSaveOutcome: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    private enum Key {
        static let kind = "kind"
        static let field = "field"
        static let errorText = "errorText"
    }

    public let kind: CELRuleSaveOutcomeKind
    public let field: String?
    public let errorText: String?

    public init(kind: CELRuleSaveOutcomeKind, field: String? = nil, errorText: String? = nil) {
        self.kind = kind
        self.field = field
        self.errorText = errorText
        super.init()
    }

    public required init?(coder: NSCoder) {
        guard
            let kindText = coder.decodeObject(of: NSString.self, forKey: Key.kind) as String?,
            let kind = CELRuleSaveOutcomeKind(rawValue: kindText)
        else { return nil }
        self.kind = kind
        self.field = coder.decodeObject(of: NSString.self, forKey: Key.field) as String?
        self.errorText = coder.decodeObject(of: NSString.self, forKey: Key.errorText) as String?
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(kind.rawValue as NSString, forKey: Key.kind)
        coder.encode(field.map { $0 as NSString }, forKey: Key.field)
        coder.encode(errorText.map { $0 as NSString }, forKey: Key.errorText)
    }
}

/// Says whether the list state comes from a configured opfilter. Before the
/// repository exists, opfilter replies with a placeholder state.
public enum CELRuleListReadiness: String {
    case configured
    case serviceNotConfigured
}

/// The CEL engine management value of the CEL rule list state. CEL is the
/// only engine, so opfilter always sends `userSetting`. The type stays because
/// the coder key stays for apps of an earlier version (AR-16).
public enum CELEngineManagement: String, Sendable {
    case userSetting
    case lockedOnByProfile
}

/// Encodes each element on its own, so one element that does not encode
/// (for example a non-finite session duration) cannot stop the rest.
enum CELRuleJSONArray {
    private static let open = Data("[".utf8)
    private static let separator = Data(",".utf8)
    private static let close = Data("]".utf8)

    static func encoded<Element: Encodable>(
        _ elements: [Element],
        ruleID: (Element) -> UUID,
        droppingUnencodable: (UUID) -> Void
    ) -> Data {
        let encoder = JSONEncoder()
        let encodedElements: [Data] = elements.compactMap { element in
            guard let encodedElement = try? encoder.encode(element) else {
                droppingUnencodable(ruleID(element))
                return nil
            }
            return encodedElement
        }
        var array = open
        for (index, encodedElement) in encodedElements.enumerated() {
            if index > 0 { array.append(separator) }
            array.append(encodedElement)
        }
        array.append(close)
        return array
    }
}

@objc(CELRuleListState)
public final class CELRuleListState: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    private enum Key {
        static let userRulesData = "userRulesData"
        static let managedRulesData = "managedRulesData"
        static let compileFailuresData = "compileFailuresData"
        static let celEngineDecides = "celEngineDecides"
        static let celEngineManagement = "celEngineManagement"
        static let usesDeprecatedFAAPolicyKey = "usesDeprecatedFAAPolicyKey"
        static let readiness = "readiness"
    }

    public let userRulesData: Data
    public let managedRulesData: Data
    public let compileFailuresData: Data
    public let celEngineDecides: Bool
    public let celEngineManagement: CELEngineManagement
    /// True when the `FAAPolicy` managed preference key holds at least one rule.
    public let usesDeprecatedFAAPolicyKey: Bool
    public let readiness: CELRuleListReadiness

    public init(
        userRulesData: Data,
        managedRulesData: Data,
        compileFailuresData: Data,
        celEngineDecides: Bool,
        celEngineManagement: CELEngineManagement,
        usesDeprecatedFAAPolicyKey: Bool,
        readiness: CELRuleListReadiness
    ) {
        self.userRulesData = userRulesData
        self.managedRulesData = managedRulesData
        self.compileFailuresData = compileFailuresData
        self.celEngineDecides = celEngineDecides
        self.celEngineManagement = celEngineManagement
        self.usesDeprecatedFAAPolicyKey = usesDeprecatedFAAPolicyKey
        self.readiness = readiness
        super.init()
    }

    /// Builds the state of a configured opfilter. A rule or compile failure
    /// that does not encode is left out and its rule ID is passed to
    /// `droppingUnencodableRule`.
    convenience init(
        userRules: [CELRuleDefinition],
        managedRules: [CELRuleDefinition],
        compileFailures: [CELRuleCompileFailure],
        celEngineDecides: Bool,
        celEngineManagement: CELEngineManagement,
        usesDeprecatedFAAPolicyKey: Bool,
        droppingUnencodableRule: (UUID) -> Void
    ) {
        self.init(
            userRulesData: CELRuleJSONArray.encoded(userRules, ruleID: \.id, droppingUnencodable: droppingUnencodableRule),
            managedRulesData: CELRuleJSONArray.encoded(managedRules, ruleID: \.id, droppingUnencodable: droppingUnencodableRule),
            compileFailuresData: CELRuleJSONArray.encoded(compileFailures, ruleID: \.ruleID, droppingUnencodable: droppingUnencodableRule),
            celEngineDecides: celEngineDecides,
            celEngineManagement: celEngineManagement,
            usesDeprecatedFAAPolicyKey: usesDeprecatedFAAPolicyKey,
            readiness: .configured
        )
    }

    public required init?(coder: NSCoder) {
        guard
            let userRulesData = coder.decodeObject(of: NSData.self, forKey: Key.userRulesData) as Data?,
            let managedRulesData = coder.decodeObject(of: NSData.self, forKey: Key.managedRulesData) as Data?,
            let compileFailuresData = coder.decodeObject(of: NSData.self, forKey: Key.compileFailuresData) as Data?,
            coder.containsValue(forKey: Key.celEngineDecides),
            let managementText = coder.decodeObject(of: NSString.self, forKey: Key.celEngineManagement) as String?,
            let celEngineManagement = CELEngineManagement(rawValue: managementText),
            let readinessText = coder.decodeObject(of: NSString.self, forKey: Key.readiness) as String?,
            let readiness = CELRuleListReadiness(rawValue: readinessText)
        else { return nil }
        self.userRulesData = userRulesData
        self.managedRulesData = managedRulesData
        self.compileFailuresData = compileFailuresData
        self.celEngineDecides = coder.decodeBool(forKey: Key.celEngineDecides)
        self.celEngineManagement = celEngineManagement
        // AR-16: an older opfilter sends no deprecation key. An older opfilter
        // reads FAAPolicy as the current key, so it shows no notice.
        self.usesDeprecatedFAAPolicyKey = coder.containsValue(forKey: Key.usesDeprecatedFAAPolicyKey)
            && coder.decodeBool(forKey: Key.usesDeprecatedFAAPolicyKey)
        self.readiness = readiness
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(userRulesData as NSData, forKey: Key.userRulesData)
        coder.encode(managedRulesData as NSData, forKey: Key.managedRulesData)
        coder.encode(compileFailuresData as NSData, forKey: Key.compileFailuresData)
        coder.encode(celEngineDecides, forKey: Key.celEngineDecides)
        coder.encode(celEngineManagement.rawValue as NSString, forKey: Key.celEngineManagement)
        coder.encode(usesDeprecatedFAAPolicyKey, forKey: Key.usesDeprecatedFAAPolicyKey)
        coder.encode(readiness.rawValue as NSString, forKey: Key.readiness)
    }

    func decodedUserRules() throws -> [CELRuleDefinition] {
        try JSONDecoder().decode([CELRuleDefinition].self, from: userRulesData)
    }

    func decodedManagedRules() throws -> [CELRuleDefinition] {
        try JSONDecoder().decode([CELRuleDefinition].self, from: managedRulesData)
    }

    func decodedCompileFailures() throws -> [CELRuleCompileFailure] {
        try JSONDecoder().decode([CELRuleCompileFailure].self, from: compileFailuresData)
    }
}

public enum CELRuleXPCClasses {
    public static let saveOutcome = NSSet(array: [CELRuleSaveOutcome.self, NSString.self]) as! Set<AnyHashable>
    public static let listState = NSSet(array: [CELRuleListState.self, NSData.self, NSString.self]) as! Set<AnyHashable>
}
