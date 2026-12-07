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

@objc(CELRuleListState)
public final class CELRuleListState: NSObject, NSSecureCoding, @unchecked Sendable {
    public static var supportsSecureCoding: Bool { true }

    private enum Key {
        static let userRulesData = "userRulesData"
        static let managedRulesData = "managedRulesData"
        static let compileFailuresData = "compileFailuresData"
        static let celEngineDecides = "celEngineDecides"
    }

    public let userRulesData: Data
    public let managedRulesData: Data
    public let compileFailuresData: Data
    public let celEngineDecides: Bool

    public init(userRulesData: Data, managedRulesData: Data, compileFailuresData: Data, celEngineDecides: Bool) {
        self.userRulesData = userRulesData
        self.managedRulesData = managedRulesData
        self.compileFailuresData = compileFailuresData
        self.celEngineDecides = celEngineDecides
        super.init()
    }

    convenience init(
        userRules: [CELRuleDefinition],
        managedRules: [CELRuleDefinition],
        compileFailures: [CELRuleCompileFailure],
        celEngineDecides: Bool
    ) throws {
        let encoder = JSONEncoder()
        self.init(
            userRulesData: try encoder.encode(userRules),
            managedRulesData: try encoder.encode(managedRules),
            compileFailuresData: try encoder.encode(compileFailures),
            celEngineDecides: celEngineDecides
        )
    }

    public required init?(coder: NSCoder) {
        guard
            let userRulesData = coder.decodeObject(of: NSData.self, forKey: Key.userRulesData) as Data?,
            let managedRulesData = coder.decodeObject(of: NSData.self, forKey: Key.managedRulesData) as Data?,
            let compileFailuresData = coder.decodeObject(of: NSData.self, forKey: Key.compileFailuresData) as Data?,
            coder.containsValue(forKey: Key.celEngineDecides)
        else { return nil }
        self.userRulesData = userRulesData
        self.managedRulesData = managedRulesData
        self.compileFailuresData = compileFailuresData
        self.celEngineDecides = coder.decodeBool(forKey: Key.celEngineDecides)
        super.init()
    }

    public func encode(with coder: NSCoder) {
        coder.encode(userRulesData as NSData, forKey: Key.userRulesData)
        coder.encode(managedRulesData as NSData, forKey: Key.managedRulesData)
        coder.encode(compileFailuresData as NSData, forKey: Key.compileFailuresData)
        coder.encode(celEngineDecides, forKey: Key.celEngineDecides)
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
    public static let listState = NSSet(array: [CELRuleListState.self, NSData.self]) as! Set<AnyHashable>
}
