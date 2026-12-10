//
//  ManagedCELRuleParserTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("parseManagedCELRule")
struct ManagedCELRuleParserTests {

    private func completeDictionary() -> [String: Any] {
        [
            "ID": "B0267342-C6B1-4348-8412-C188DF765752",
            "Title": "Protect PAM",
            "Description": "Only the login tools change PAM",
            "MITRE": ["T1556.003"],
            "AppliesPath": "/etc/pam.d",
            "AppliesWhen": "process.team_id == 'apple'",
            "Evaluate": "ALLOW",
            "AuthorizationSessionSeconds": 120.0
        ]
    }

    private func parsedSessionSeconds(fromPlistFragment fragment: String) throws -> TimeInterval? {
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>Title</key><string>Protect PAM</string>
        <key>AppliesPath</key><string>/etc/pam.d</string>
        <key>Evaluate</key><string>ALLOW</string>
        <key>AuthorizationSessionSeconds</key>\(fragment)
        </dict></plist>
        """
        let object = try PropertyListSerialization.propertyList(from: Data(plist.utf8), options: [], format: nil)
        let dictionary = try #require(object as? [String: Any])
        return parseManagedCELRule(dictionary)?.authorizationSessionDuration
    }

    private func parsedRule(appliesWhenPlistFragment fragment: String) throws -> CELRuleDefinition? {
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>Title</key><string>Protect PAM</string>
        <key>AppliesPath</key><string>/etc/pam.d</string>
        <key>AppliesWhen</key>\(fragment)
        <key>Evaluate</key><string>ALLOW</string>
        </dict></plist>
        """
        let object = try PropertyListSerialization.propertyList(from: Data(plist.utf8), options: [], format: nil)
        let dictionary = try #require(object as? [String: Any])
        return parseManagedCELRule(dictionary)
    }

    private func managedSources(_ definition: CELRuleDefinition) -> CELPolicySources {
        CELPolicySources(builtinRules: [], managedRules: [definition], userRules: [])
    }

    @Test("parses every key")
    func parsesEveryKey() {
        let rule = parseManagedCELRule(completeDictionary())

        #expect(rule?.id == UUID(uuidString: "B0267342-C6B1-4348-8412-C188DF765752"))
        #expect(rule?.title == "Protect PAM")
        #expect(rule?.ruleDescription == "Only the login tools change PAM")
        #expect(rule?.mitreTechniqueIDs == [MITRETechniqueID("T1556.003")!])
        #expect(rule?.appliesPath == "/etc/pam.d")
        #expect(rule?.appliesCondition == "process.team_id == 'apple'")
        #expect(rule?.evaluation == "ALLOW")
        #expect(rule?.authorizationSessionDuration == 120)
    }

    @Test("absent DoubleStarParentMatching gives allNestedDirectories")
    func absentDoubleStarParentMatchingGivesAllNestedDirectories() {
        #expect(parseManagedCELRule(completeDictionary())?.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("DoubleStarParentMatching is parsed", arguments: [
        ("all_nested_directories", DoubleStarParentMatching.allNestedDirectories),
        ("stop_at_double_star", DoubleStarParentMatching.stopAtDoubleStar),
    ])
    func doubleStarParentMatchingIsParsed(name: String, expected: DoubleStarParentMatching) {
        var dictionary = completeDictionary()
        dictionary["DoubleStarParentMatching"] = name

        #expect(parseManagedCELRule(dictionary)?.doubleStarParentMatching == expected)
    }

    @Test("an unknown DoubleStarParentMatching value gives allNestedDirectories", arguments: ["stop_at_doublestar", "", "STOP_AT_DOUBLE_STAR"])
    func unknownDoubleStarParentMatchingGivesAllNestedDirectories(name: String) {
        var dictionary = completeDictionary()
        dictionary["DoubleStarParentMatching"] = name

        #expect(parseManagedCELRule(dictionary)?.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("a DoubleStarParentMatching value that is not a string gives allNestedDirectories")
    func nonStringDoubleStarParentMatchingGivesAllNestedDirectories() {
        var dictionary = completeDictionary()
        dictionary["DoubleStarParentMatching"] = 1

        #expect(parseManagedCELRule(dictionary)?.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("skips a dictionary with a missing required key", arguments: ["Title", "AppliesPath", "Evaluate"])
    func skipsMissingRequiredKey(key: String) {
        var dictionary = completeDictionary()
        dictionary[key] = nil

        #expect(parseManagedCELRule(dictionary) == nil)
    }

    @Test("skips an empty title and a required key with the wrong type")
    func skipsEmptyTitleAndWrongTypes() {
        for (key, badValue) in [("Title", "" as Any), ("Title", 5 as Any), ("AppliesPath", 5 as Any), ("Evaluate", ["ALLOW"] as Any)] {
            var dictionary = completeDictionary()
            dictionary[key] = badValue
            #expect(parseManagedCELRule(dictionary) == nil, "\(key) = \(badValue)")
        }
    }

    @Test("keeps an applies path that is not valid so the policy lists the rule as not enforced", arguments: ["", "etc", "/", "/etc//pam.d"])
    func keepsInvalidAppliesPathAsNotEnforced(path: String) throws {
        var dictionary = completeDictionary()
        dictionary["AppliesPath"] = path

        let definition = try #require(parseManagedCELRule(dictionary))
        let policy = CELDecidingPolicy(managedSources(definition))

        #expect(definition.appliesPath == path)
        #expect(policy.compileFailures.map(\.ruleID) == [definition.id])
        #expect(policy.compileFailures.map(\.enforcement) == [.notEnforced])
        #expect(policy.policy.rules.isEmpty)
    }

    @Test("fails closed on an applies condition that is not text",
          arguments: ["<integer>1</integer>", "<array><string>true</string></array>"])
    func failsClosedOnAppliesConditionThatIsNotText(fragment: String) throws {
        let definition = try #require(try parsedRule(appliesWhenPlistFragment: fragment))
        let policy = CELDecidingPolicy(managedSources(definition))

        #expect(policy.compileFailures.map(\.ruleID) == [definition.id])
        #expect(policy.compileFailures.map(\.enforcement) == [.deniesAllAccess])
        #expect(policy.policy.rules.map(\.appliesPath) == ["/etc/pam.d"])
        #expect(policy.policy.rules.map(\.evaluation.source) == [CELDecidingPolicy.denyAll.source])
    }

    @Test("keeps a rule whose applies path has one trailing slash")
    func keepsTrailingSlashPath() {
        var dictionary = completeDictionary()
        dictionary["AppliesPath"] = "/etc/pam.d/"

        #expect(parseManagedCELRule(dictionary)?.appliesPath == "/etc/pam.d/")
    }

    @Test("derives the ID from AppliesPath and Title when ID is absent")
    func derivesIDWhenAbsent() {
        var dictionary = completeDictionary()
        dictionary["ID"] = nil

        let expected = uuidV5(namespace: uuidV5URLNamespace, name: "/etc/pam.d\nProtect PAM")
        #expect(parseManagedCELRule(dictionary)?.id == expected)
    }

    @Test("derives the ID when ID is not a UUID")
    func derivesIDWhenNotUUID() {
        var dictionary = completeDictionary()
        dictionary["ID"] = "not-a-uuid"

        let expected = uuidV5(namespace: uuidV5URLNamespace, name: "/etc/pam.d\nProtect PAM")
        #expect(parseManagedCELRule(dictionary)?.id == expected)
    }

    @Test("keeps the rule and drops an invalid MITRE ID")
    func dropsInvalidMITREID() {
        var dictionary = completeDictionary()
        dictionary["MITRE"] = ["T1556.003", "bad"]

        #expect(parseManagedCELRule(dictionary)?.mitreTechniqueIDs == [MITRETechniqueID("T1556.003")!])
    }

    @Test("uses empty defaults for optional keys that are absent")
    func optionalKeyDefaults() {
        var dictionary = completeDictionary()
        for key in ["Description", "MITRE", "AppliesWhen"] { dictionary[key] = nil }

        let rule = parseManagedCELRule(dictionary)
        #expect(rule?.ruleDescription == "")
        #expect(rule?.mitreTechniqueIDs == [])
        #expect(rule?.appliesCondition == nil)
    }

    @Test("uses 300 seconds when the session length is missing")
    func sessionLengthMissing() {
        var dictionary = completeDictionary()
        dictionary["AuthorizationSessionSeconds"] = nil

        #expect(parseManagedCELRule(dictionary)?.authorizationSessionDuration == 300)
    }

    @Test("uses 300 seconds when the session length is not a number")
    func sessionLengthNotANumber() {
        var dictionary = completeDictionary()
        dictionary["AuthorizationSessionSeconds"] = "120"

        #expect(parseManagedCELRule(dictionary)?.authorizationSessionDuration == 300)
    }

    @Test("uses 300 seconds for a session length from a plist that is not finite or not above zero",
          arguments: [
            "<real>+infinity</real>", "<real>-infinity</real>", "<real>nan</real>",
            "<integer>0</integer>", "<integer>-1</integer>"
          ])
    func sessionLengthFromPlistNotUsable(fragment: String) throws {
        #expect(try parsedSessionSeconds(fromPlistFragment: fragment) == 300)
    }

    @Test("keeps a positive session length from a plist")
    func sessionLengthFromPlistPositive() throws {
        #expect(try parsedSessionSeconds(fromPlistFragment: "<integer>45</integer>") == 45)
    }
}

@Suite("parseManagedCELRules")
struct ManagedCELRulesPreferenceTests {

    @Test("gives malformed for a value that is not an array")
    func malformedWhenNotArray() {
        guard case .malformed = parseManagedCELRules("not an array") else {
            Issue.record("expected malformed")
            return
        }
    }

    @Test("gives absent for a missing value")
    func absentWhenMissing() {
        guard case .absent = parseManagedCELRules(nil) else {
            Issue.record("expected absent")
            return
        }
    }

    @Test("keeps the valid rules and skips the invalid ones")
    func skipsInvalidEntries() {
        let valid: [String: Any] = ["Title": "A", "AppliesPath": "/a", "Evaluate": "ALLOW"]
        let invalid: [String: Any] = ["Title": "B"]

        guard case .entries(let rules) = parseManagedCELRules([valid, invalid, "text"]) else {
            Issue.record("expected entries")
            return
        }
        #expect(rules.map(\.title) == ["A"])
    }
}
