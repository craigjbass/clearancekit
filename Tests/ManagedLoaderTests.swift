//
//  ManagedLoaderTests.swift
//  clearancekitTests
//

import Testing
import Foundation

// MARK: - parseManagedPolicyRule

@Suite("parseManagedPolicyRule")
struct ManagedPolicyRuleParserTests {

    @Test("returns a rule with all fields populated")
    func allFieldsPopulated() {
        let id = UUID()
        let dict: [String: Any] = [
            "ID": id.uuidString,
            "ProtectedPathPrefix": "/protected/path",
            "AllowedProcessPaths": ["/usr/bin/tool"],
            "AllowedSignatures": ["TEAM1:com.example.app"],
            "AllowedAncestorProcessPaths": ["/usr/bin/parent"],
            "AllowedAncestorSignatures": ["TEAM2:com.example.parent"],
        ]

        let rule = parseManagedPolicyRule(dict)

        #expect(rule?.id == id)
        #expect(rule?.protectedPathPrefix == "/protected/path")
        #expect(rule?.source == .mdm)
        #expect(rule?.allowedProcessPaths == ["/usr/bin/tool"])
        #expect(rule?.allowedSignatures == [ProcessSignature(teamID: "TEAM1", signingID: "com.example.app")])
        #expect(rule?.allowedAncestorProcessPaths == ["/usr/bin/parent"])
        #expect(rule?.allowedAncestorSignatures == [ProcessSignature(teamID: "TEAM2", signingID: "com.example.parent")])
    }

    @Test("returns nil when ProtectedPathPrefix is missing")
    func missingProtectedPathPrefix() {
        let dict: [String: Any] = ["AllowedProcessPaths": ["/usr/bin/tool"]]

        #expect(parseManagedPolicyRule(dict) == nil)
    }

    @Test("returns nil when ProtectedPathPrefix is empty")
    func emptyProtectedPathPrefix() {
        let dict: [String: Any] = ["ProtectedPathPrefix": ""]

        #expect(parseManagedPolicyRule(dict) == nil)
    }

    @Test("uses explicit ID when a valid UUID string is present")
    func explicitIDIsUsed() {
        let id = UUID()
        let dict: [String: Any] = [
            "ID": id.uuidString,
            "ProtectedPathPrefix": "/any/path",
        ]

        #expect(parseManagedPolicyRule(dict)?.id == id)
    }

    @Test("derives deterministic ID from ProtectedPathPrefix when ID is absent")
    func deterministicIDFromPath() {
        let path = "/protected/deterministic"
        let dict: [String: Any] = ["ProtectedPathPrefix": path]

        let expected = uuidV5(namespace: uuidV5URLNamespace, name: path)
        #expect(parseManagedPolicyRule(dict)?.id == expected)
    }

    @Test("derives deterministic ID from ProtectedPathPrefix when ID is not a valid UUID")
    func deterministicIDWhenIDIsInvalid() {
        let path = "/protected/invalid-id"
        let dict: [String: Any] = [
            "ID": "not-a-uuid",
            "ProtectedPathPrefix": path,
        ]

        let expected = uuidV5(namespace: uuidV5URLNamespace, name: path)
        #expect(parseManagedPolicyRule(dict)?.id == expected)
    }

    @Test("parses AllowedSignatures in teamID:signingID format")
    func signaturesAreParsed() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/some/path",
            "AllowedSignatures": ["apple:com.apple.Safari", "37KMK6XFTT:*"],
        ]

        let rule = parseManagedPolicyRule(dict)
        #expect(rule?.allowedSignatures == [
            ProcessSignature(teamID: "apple",       signingID: "com.apple.Safari"),
            ProcessSignature(teamID: "37KMK6XFTT",  signingID: "*"),
        ])
    }

    @Test("drops signature strings that are missing the colon separator")
    func signatureWithoutColonIsDropped() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/some/path",
            "AllowedSignatures": ["no-colon-here"],
        ]

        #expect(parseManagedPolicyRule(dict)?.allowedSignatures.isEmpty == true)
    }

    @Test("empty AllowedProcessPaths produces rule with no allowed process paths")
    func emptyAllowedProcessPaths() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/some/path",
            "AllowedProcessPaths": [String](),
        ]

        #expect(parseManagedPolicyRule(dict)?.allowedProcessPaths.isEmpty == true)
    }

    @Test("empty AllowedSignatures produces rule with no allowed signatures")
    func emptyAllowedSignatures() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/some/path",
            "AllowedSignatures": [String](),
        ]

        #expect(parseManagedPolicyRule(dict)?.allowedSignatures.isEmpty == true)
    }

    @Test("absent optional arrays default to empty")
    func absentOptionalArraysDefaultToEmpty() {
        let dict: [String: Any] = ["ProtectedPathPrefix": "/minimal/path"]

        let rule = parseManagedPolicyRule(dict)
        #expect(rule?.allowedProcessPaths.isEmpty == true)
        #expect(rule?.allowedSignatures.isEmpty == true)
        #expect(rule?.allowedAncestorProcessPaths.isEmpty == true)
        #expect(rule?.allowedAncestorSignatures.isEmpty == true)
    }

    @Test("EnforceOnWriteOnly true is parsed")
    func enforceOnWriteOnlyTrue() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/etc/pam.d",
            "EnforceOnWriteOnly": true,
        ]

        #expect(parseManagedPolicyRule(dict)?.enforceOnWriteOnly == true)
    }

    @Test("EnforceOnWriteOnly false is parsed")
    func enforceOnWriteOnlyFalse() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/etc/pam.d",
            "EnforceOnWriteOnly": false,
        ]

        #expect(parseManagedPolicyRule(dict)?.enforceOnWriteOnly == false)
    }

    @Test("absent EnforceOnWriteOnly defaults to false")
    func enforceOnWriteOnlyAbsent() {
        let dict: [String: Any] = ["ProtectedPathPrefix": "/etc/pam.d"]

        #expect(parseManagedPolicyRule(dict)?.enforceOnWriteOnly == false)
    }

    @Test("EnforceOnWriteOnly with non-bool type defaults to false")
    func enforceOnWriteOnlyWrongType() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/etc/pam.d",
            "EnforceOnWriteOnly": "true",  // String, not Bool
        ]

        #expect(parseManagedPolicyRule(dict)?.enforceOnWriteOnly == false)
    }

    @Test("absent ResponsibleProcessChecks gives the default list")
    func responsibleProcessChecksAbsent() {
        let dict: [String: Any] = ["ProtectedPathPrefix": "/a/secret"]

        #expect(parseManagedPolicyRule(dict)?.responsibleProcessChecks == defaultResponsibleProcessChecks)
    }

    @Test("absent ResponsibleProcessChecks gives the WebContent variants")
    func responsibleProcessChecksAbsentGivesWebContentVariants() throws {
        let rule = try #require(parseManagedPolicyRule(["ProtectedPathPrefix": "/a/secret"]))

        #expect(rule.responsibleProcessChecks.contains(ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.CaptivePortal")))
    }

    @Test("ResponsibleProcessChecks entries are parsed")
    func responsibleProcessChecksPresent() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/secret",
            "ResponsibleProcessChecks": ["TEAM1:com.example.helper"],
        ]

        #expect(parseManagedPolicyRule(dict)?.responsibleProcessChecks == [ProcessSignature(teamID: "TEAM1", signingID: "com.example.helper")])
    }

    @Test("wildcard ResponsibleProcessChecks entries are dropped")
    func wildcardResponsibleProcessChecksAreDropped() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/secret",
            "ResponsibleProcessChecks": ["*:*", "apple:*", "*:com.example.other", "TEAM1:com.example.helper"],
        ]

        #expect(parseManagedPolicyRule(dict)?.responsibleProcessChecks == [ProcessSignature(teamID: "TEAM1", signingID: "com.example.helper")])
    }

    @Test("empty ResponsibleProcessChecks turns the checks off")
    func responsibleProcessChecksEmpty() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/secret",
            "ResponsibleProcessChecks": [String](),
        ]

        #expect(parseManagedPolicyRule(dict)?.responsibleProcessChecks == [])
    }

    @Test("DoubleStarParentMatching stop_at_double_star is parsed")
    func doubleStarParentMatchingStopAtDoubleStar() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/**/secret",
            "DoubleStarParentMatching": "stop_at_double_star",
        ]

        #expect(parseManagedPolicyRule(dict)?.doubleStarParentMatching == .stopAtDoubleStar)
    }

    @Test("DoubleStarParentMatching all_nested_directories is parsed")
    func doubleStarParentMatchingAllNestedDirectories() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/**/secret",
            "DoubleStarParentMatching": "all_nested_directories",
        ]

        #expect(parseManagedPolicyRule(dict)?.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("absent DoubleStarParentMatching on a double-star pattern gives stopAtDoubleStar")
    func doubleStarParentMatchingAbsentOnDoubleStarPattern() {
        let dict: [String: Any] = ["ProtectedPathPrefix": "/a/**/secret"]

        #expect(parseManagedPolicyRule(dict)?.doubleStarParentMatching == .stopAtDoubleStar)
    }

    @Test("absent DoubleStarParentMatching on a plain pattern gives allNestedDirectories")
    func doubleStarParentMatchingAbsentOnPlainPattern() {
        let dict: [String: Any] = ["ProtectedPathPrefix": "/a/secret"]

        #expect(parseManagedPolicyRule(dict)?.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("unknown DoubleStarParentMatching value gives allNestedDirectories")
    func doubleStarParentMatchingUnknownValue() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/**/secret",
            "DoubleStarParentMatching": "sometimes",
        ]

        #expect(parseManagedPolicyRule(dict)?.doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("DoubleStarParentMatching with non-string type gives allNestedDirectories")
    func doubleStarParentMatchingWrongType() {
        let dict: [String: Any] = [
            "ProtectedPathPrefix": "/a/**/secret",
            "DoubleStarParentMatching": true,
        ]

        #expect(parseManagedPolicyRule(dict)?.doubleStarParentMatching == .allNestedDirectories)
    }
}

// MARK: - parseManagedAllowlistEntry

@Suite("managed allowlist risk")
struct ManagedAllowlistRiskTests {
    @Test("a Networking allowlist entry is reported as a WebKit service risk")
    func networkingEntryIsReported() throws {
        let entry = try #require(parseManagedAllowlistEntry(["SigningID": "com.apple.WebKit.Networking", "PlatformBinary": true]))

        #expect(managedAllowlistEntriesWithRisk([entry]).map(\.id) == [entry.id])
    }

    @Test("an ordinary allowlist entry is not reported")
    func ordinaryEntryIsNotReported() throws {
        let entry = try #require(parseManagedAllowlistEntry(["SigningID": "com.apple.finder", "PlatformBinary": true]))

        #expect(managedAllowlistEntriesWithRisk([entry]).isEmpty)
    }
}

@Suite("parseManagedAllowlistEntry")
struct ManagedAllowlistEntryParserTests {

    @Test("returns an entry matching by SigningID")
    func entryWithSigningID() {
        let dict: [String: Any] = ["SigningID": "com.example.tool"]

        let entry = parseManagedAllowlistEntry(dict)
        #expect(entry?.signingID == "com.example.tool")
        #expect(entry?.processPath == "")
    }

    @Test("returns an entry matching by ProcessPath")
    func entryWithProcessPath() {
        let dict: [String: Any] = ["ProcessPath": "/usr/bin/tool"]

        let entry = parseManagedAllowlistEntry(dict)
        #expect(entry?.processPath == "/usr/bin/tool")
        #expect(entry?.signingID == "")
    }

    @Test("returns nil when both SigningID and ProcessPath are absent")
    func bothAbsentReturnsNil() {
        let dict: [String: Any] = ["PlatformBinary": true]

        #expect(parseManagedAllowlistEntry(dict) == nil)
    }

    @Test("returns nil when both SigningID and ProcessPath are empty strings")
    func bothEmptyReturnsNil() {
        let dict: [String: Any] = ["SigningID": "", "ProcessPath": ""]

        #expect(parseManagedAllowlistEntry(dict) == nil)
    }

    @Test("reads PlatformBinary true correctly")
    func platformBinaryTrue() {
        let dict: [String: Any] = ["SigningID": "com.apple.tool", "PlatformBinary": true]

        #expect(parseManagedAllowlistEntry(dict)?.platformBinary == true)
    }

    @Test("defaults PlatformBinary to false when absent")
    func platformBinaryDefaultsFalse() {
        let dict: [String: Any] = ["SigningID": "com.example.app"]

        #expect(parseManagedAllowlistEntry(dict)?.platformBinary == false)
    }

    @Test("applies TeamID constraint")
    func teamIDIsApplied() {
        let dict: [String: Any] = ["SigningID": "com.example.app", "TeamID": "ABCDE12345"]

        #expect(parseManagedAllowlistEntry(dict)?.teamID == "ABCDE12345")
    }

    @Test("uses explicit ID when a valid UUID string is present")
    func explicitIDIsUsed() {
        let id = UUID()
        let dict: [String: Any] = ["ID": id.uuidString, "SigningID": "com.example.app"]

        #expect(parseManagedAllowlistEntry(dict)?.id == id)
    }

    @Test("derives deterministic ID from SigningID when ID is absent")
    func deterministicIDFromSigningID() {
        let signingID = "com.example.deterministic"
        let dict: [String: Any] = ["SigningID": signingID]

        let expected = uuidV5(namespace: uuidV5URLNamespace, name: signingID)
        #expect(parseManagedAllowlistEntry(dict)?.id == expected)
    }

    @Test("derives deterministic ID from ProcessPath when SigningID is absent")
    func deterministicIDFromProcessPath() {
        let processPath = "/usr/bin/deterministic"
        let dict: [String: Any] = ["ProcessPath": processPath]

        let expected = uuidV5(namespace: uuidV5URLNamespace, name: processPath)
        #expect(parseManagedAllowlistEntry(dict)?.id == expected)
    }

    @Test("deterministic UUID uses same namespace and algorithm as ManagedPolicyLoader derivation")
    func deterministicIDMatchesPolicyLoaderDerivation() {
        let sharedName = "/shared/path"
        let allowlistEntry = parseManagedAllowlistEntry(["ProcessPath": sharedName])
        let policyRule     = parseManagedPolicyRule(["ProtectedPathPrefix": sharedName])

        #expect(allowlistEntry?.id == policyRule?.id)
    }
}

// MARK: - parseManagedQuietList

@Suite("parseManagedQuietList")
struct ManagedQuietListParserTests {

    @Test("missing preference is absent")
    func missingPreferenceIsAbsent() {
        guard case .absent = parseManagedQuietList(nil) else {
            Issue.record("Expected .absent")
            return
        }
    }

    @Test("parses valid entries")
    func parsesValidEntries() {
        let id = UUID()
        let preference: [Any] = [
            ["ID": id.uuidString, "SigningID": "com.example.noisy", "TeamID": "TEAM123"],
            ["ProcessPath": "/usr/local/bin/noisy"],
            ["SigningID": "com.apple.noisy", "PlatformBinary": true] as [String: Any],
        ]

        guard case .entries(let entries) = parseManagedQuietList(preference) else {
            Issue.record("Expected .entries")
            return
        }

        #expect(entries.count == 3)
        #expect(entries[0] == QuietListEntry(id: id, signingID: "com.example.noisy", processPath: "", platformBinary: false, teamID: "TEAM123"))
        #expect(entries[1].processPath == "/usr/local/bin/noisy")
        #expect(entries[2].platformBinary)
    }

    @Test("skips an entry with no SigningID or ProcessPath")
    func skipsInvalidEntry() {
        let preference: [Any] = [
            ["TeamID": "TEAM123"],
            ["SigningID": "com.example.noisy"],
        ]

        guard case .entries(let entries) = parseManagedQuietList(preference) else {
            Issue.record("Expected .entries")
            return
        }

        #expect(entries.map(\.signingID) == ["com.example.noisy"])
    }

    @Test("skips an item that is not a dictionary")
    func skipsNonDictionaryItem() {
        let preference: [Any] = [
            "com.example.noisy",
            ["SigningID": "com.example.other"],
        ]

        guard case .entries(let entries) = parseManagedQuietList(preference) else {
            Issue.record("Expected .entries")
            return
        }

        #expect(entries.map(\.signingID) == ["com.example.other"])
    }

    @Test("a value that is not an array is malformed")
    func nonArrayIsMalformed() {
        guard case .malformed = parseManagedQuietList("com.example.noisy") else {
            Issue.record("Expected .malformed")
            return
        }
    }

    @Test("derives a deterministic ID from SigningID when ID is absent")
    func derivesDeterministicID() {
        let entry = parseManagedQuietListEntry(["SigningID": "com.example.noisy"])

        #expect(entry?.id == uuidV5(namespace: uuidV5URLNamespace, name: "com.example.noisy"))
    }
}

@Suite("ManagedQuietListPreference.resolved")
struct ManagedQuietListPreferenceTests {
    private let previous = [QuietListEntry(id: UUID(), signingID: "com.example.previous", processPath: "", platformBinary: false, teamID: "")]

    @Test("absent resolves to an empty list")
    func absentResolvesToEmpty() {
        #expect(ManagedQuietListPreference.absent.resolved(keeping: previous).isEmpty)
    }

    @Test("entries resolve to the new entries")
    func entriesResolveToNewEntries() {
        let replacement = [QuietListEntry(id: UUID(), signingID: "com.example.new", processPath: "", platformBinary: false, teamID: "")]

        #expect(ManagedQuietListPreference.entries(replacement).resolved(keeping: previous) == replacement)
    }

    @Test("malformed keeps the previous list")
    func malformedKeepsPrevious() {
        #expect(ManagedQuietListPreference.malformed.resolved(keeping: previous) == previous)
    }
}

@Suite("parseManagedDisabledBaselineAllowlist")
struct ManagedDisabledBaselineAllowlistParserTests {
    @Test("a missing preference is absent")
    func missingPreferenceIsAbsent() {
        #expect(parseManagedDisabledBaselineAllowlist(nil) == .absent)
    }

    @Test("an array of signing IDs gives those signing IDs")
    func arrayGivesSigningIDs() {
        let preference = parseManagedDisabledBaselineAllowlist(["com.apple.finder", "com.apple.lsd"])
        #expect(preference == .signingIDs(["com.apple.finder", "com.apple.lsd"]))
    }

    @Test("array items that are not strings or are empty are dropped")
    func nonStringItemsAreDropped() {
        let preference = parseManagedDisabledBaselineAllowlist(["com.apple.finder", 5, ""] as [Any])
        #expect(preference == .signingIDs(["com.apple.finder"]))
    }

    @Test("a value that is not an array is malformed")
    func nonArrayIsMalformed() {
        #expect(parseManagedDisabledBaselineAllowlist("com.apple.finder") == .malformed)
    }
}

@Suite("ManagedDisabledBaselineAllowlistPreference.resolved")
struct ManagedDisabledBaselineAllowlistPreferenceTests {
    @Test("absent resolves to no signing IDs")
    func absentResolvesToEmpty() {
        #expect(ManagedDisabledBaselineAllowlistPreference.absent.resolved(keeping: ["com.apple.finder"]).isEmpty)
    }

    @Test("malformed keeps the previous signing IDs")
    func malformedKeepsPrevious() {
        #expect(ManagedDisabledBaselineAllowlistPreference.malformed.resolved(keeping: ["com.apple.finder"]) == ["com.apple.finder"])
    }

    @Test("signing IDs resolve to themselves")
    func signingIDsResolveToThemselves() {
        #expect(ManagedDisabledBaselineAllowlistPreference.signingIDs(["com.apple.lsd"]).resolved(keeping: ["com.apple.finder"]) == ["com.apple.lsd"])
    }
}

@Suite("enabledBaselineAllowlist")
struct EnabledBaselineAllowlistTests {
    @Test("no disabled signing IDs gives the full baseline allowlist")
    func noDisabledGivesFullBaseline() {
        #expect(enabledBaselineAllowlist(disabledSigningIDs: []).map(\.id) == baselineAllowlist.map(\.id))
    }

    @Test("a disabled signing ID removes that baseline entry only")
    func disabledSigningIDRemovesEntry() {
        let enabled = enabledBaselineAllowlist(disabledSigningIDs: ["com.apple.finder"])
        #expect(!enabled.contains { $0.signingID == "com.apple.finder" })
        #expect(enabled.count == baselineAllowlist.count - 1)
    }
}

@Suite("parseManagedAuditLogSensitiveFieldsPublic")
struct ManagedAuditLogSensitiveFieldsParserTests {
    @Test("a missing preference is absent")
    func missingPreferenceIsAbsent() {
        #expect(parseManagedAuditLogSensitiveFieldsPublic(nil) == .absent)
    }

    @Test("true makes the sensitive fields visible")
    func trueIsVisible() {
        #expect(parseManagedAuditLogSensitiveFieldsPublic(true) == .sensitiveFields(.visible))
    }

    @Test("false keeps the sensitive fields redacted")
    func falseIsRedacted() {
        #expect(parseManagedAuditLogSensitiveFieldsPublic(false) == .sensitiveFields(.redacted))
    }

    @Test("a value that is not a plist boolean is malformed, including the integer 1")
    func nonBooleanIsMalformed() {
        #expect(parseManagedAuditLogSensitiveFieldsPublic("true") == .malformed)
        #expect(parseManagedAuditLogSensitiveFieldsPublic(NSNumber(value: 1)) == .malformed)
    }
}

@Suite("ManagedAuditLogSensitiveFieldsPreference.profileSensitiveFields")
struct ManagedAuditLogSensitiveFieldsPreferenceTests {
    @Test("absent resolves to no profile value")
    func absentResolvesToNil() {
        #expect(ManagedAuditLogSensitiveFieldsPreference.absent.profileSensitiveFields == nil)
    }

    @Test("malformed resolves to redacted, so a bad profile never shows the sensitive fields")
    func malformedResolvesToRedacted() {
        #expect(ManagedAuditLogSensitiveFieldsPreference.malformed.profileSensitiveFields == .redacted)
    }

    @Test("a value resolves to itself")
    func valueResolvesToItself() {
        #expect(ManagedAuditLogSensitiveFieldsPreference.sensitiveFields(.visible).profileSensitiveFields == .visible)
    }
}

@Suite("parseManagedAuditLogAllowDecisions")
struct ManagedAuditLogAllowDecisionsParserTests {
    @Test("a missing preference is absent")
    func missingPreferenceIsAbsent() {
        #expect(parseManagedAuditLogAllowDecisions(nil) == .absent)
    }

    @Test("true logs allow decisions")
    func trueIsLogged() {
        #expect(parseManagedAuditLogAllowDecisions(true) == .allowDecisions(.logged))
    }

    @Test("false omits allow decisions")
    func falseIsOmitted() {
        #expect(parseManagedAuditLogAllowDecisions(false) == .allowDecisions(.omitted))
    }

    @Test("a value that is not a plist boolean is malformed, including the integer 1")
    func nonBooleanIsMalformed() {
        #expect(parseManagedAuditLogAllowDecisions("true") == .malformed)
        #expect(parseManagedAuditLogAllowDecisions(NSNumber(value: 1)) == .malformed)
    }
}

@Suite("parseManagedCELEngineDecides")
struct ManagedCELEngineDecidesParserTests {
    @Test("a missing preference is absent and leaves the user setting in force")
    func missingPreferenceIsAbsent() {
        #expect(parseManagedCELEngineDecides(nil) == .absent)
        #expect(ManagedCELEngineDecidesPreference.absent.profileManagement == .userSetting)
    }

    @Test("true locks the CEL engine on")
    func trueLocksOn() {
        #expect(parseManagedCELEngineDecides(true) == .lockedOn)
        #expect(ManagedCELEngineDecidesPreference.lockedOn.profileManagement == .lockedOnByProfile)
    }

    @Test("false is ignored, so the user setting stays in force")
    func falseIsIgnored() {
        #expect(parseManagedCELEngineDecides(false) == .falseIgnored)
        #expect(ManagedCELEngineDecidesPreference.falseIgnored.profileManagement == .userSetting)
    }

    @Test("a value that is not a plist boolean is malformed and leaves the user setting in force")
    func nonBooleanIsMalformed() {
        #expect(parseManagedCELEngineDecides("true") == .malformed)
        #expect(parseManagedCELEngineDecides(NSNumber(value: 1)) == .malformed)
        #expect(ManagedCELEngineDecidesPreference.malformed.profileManagement == .userSetting)
    }
}

@Suite("ManagedAuditLogAllowDecisionsPreference.profileAllowDecisions")
struct ManagedAuditLogAllowDecisionsPreferenceTests {
    @Test("absent resolves to no profile value")
    func absentResolvesToNil() {
        #expect(ManagedAuditLogAllowDecisionsPreference.absent.profileAllowDecisions == nil)
    }

    @Test("malformed resolves to omitted, so a bad profile never adds allow lines")
    func malformedResolvesToOmitted() {
        #expect(ManagedAuditLogAllowDecisionsPreference.malformed.profileAllowDecisions == .omitted)
    }

    @Test("a value resolves to itself")
    func valueResolvesToItself() {
        #expect(ManagedAuditLogAllowDecisionsPreference.allowDecisions(.logged).profileAllowDecisions == .logged)
    }
}

@Suite("parseManagedPolicy")
struct ManagedPolicyListParserTests {
    @Test("a missing preference is absent")
    func missingPreferenceIsAbsent() {
        guard case .absent = parseManagedPolicy(nil) else {
            Issue.record("Expected .absent")
            return
        }
    }

    @Test("an array of rule dictionaries gives those rules")
    func arrayGivesRules() {
        guard case .entries(let rules) = parseManagedPolicy([["ProtectedPathPrefix": "/secret"]]) else {
            Issue.record("Expected .entries")
            return
        }
        #expect(rules.map(\.protectedPathPrefix) == ["/secret"])
    }

    @Test("an item that is not a dictionary is skipped and the other rules are kept")
    func nonDictionaryItemIsSkipped() {
        let preference: [Any] = ["/not-a-rule", ["ProtectedPathPrefix": "/secret"]]
        guard case .entries(let rules) = parseManagedPolicy(preference) else {
            Issue.record("Expected .entries")
            return
        }
        #expect(rules.map(\.protectedPathPrefix) == ["/secret"])
    }

    @Test("a value that is not an array is malformed")
    func nonArrayIsMalformed() {
        guard case .malformed = parseManagedPolicy(["ProtectedPathPrefix": "/secret"]) else {
            Issue.record("Expected .malformed")
            return
        }
    }
}

@Suite("parseManagedAllowlist")
struct ManagedAllowlistListParserTests {
    @Test("a missing preference is absent")
    func missingPreferenceIsAbsent() {
        guard case .absent = parseManagedAllowlist(nil) else {
            Issue.record("Expected .absent")
            return
        }
    }

    @Test("an item that is not a dictionary is skipped and the other entries are kept")
    func nonDictionaryItemIsSkipped() {
        let preference: [Any] = ["com.example.app", ["SigningID": "com.example.other"]]
        guard case .entries(let entries) = parseManagedAllowlist(preference) else {
            Issue.record("Expected .entries")
            return
        }
        #expect(entries.map(\.signingID) == ["com.example.other"])
    }

    @Test("a value that is not an array is malformed")
    func nonArrayIsMalformed() {
        guard case .malformed = parseManagedAllowlist("com.example.app") else {
            Issue.record("Expected .malformed")
            return
        }
    }
}

@Suite("parseManagedJailRules")
struct ManagedJailRuleListParserTests {
    @Test("a missing preference is absent")
    func missingPreferenceIsAbsent() {
        guard case .absent = parseManagedJailRules(nil) else {
            Issue.record("Expected .absent")
            return
        }
    }

    @Test("an item that is not a dictionary is skipped and the other rules are kept")
    func nonDictionaryItemIsSkipped() {
        let preference: [Any] = [42, ["Name": "Jail", "JailedSignature": "TEAM123:com.example.app"]]
        guard case .entries(let rules) = parseManagedJailRules(preference) else {
            Issue.record("Expected .entries")
            return
        }
        #expect(rules.map(\.name) == ["Jail"])
    }

    @Test("a value that is not an array is malformed")
    func nonArrayIsMalformed() {
        guard case .malformed = parseManagedJailRules(["Name": "Jail"]) else {
            Issue.record("Expected .malformed")
            return
        }
    }
}

@Suite("ManagedListPreference.resolved")
struct ManagedListPreferenceTests {
    private let previous = [FAARule(protectedPathPrefix: "/previous")]

    @Test("absent resolves to an empty list")
    func absentResolvesToEmpty() {
        #expect(ManagedListPreference<FAARule>.absent.resolved(keeping: previous).isEmpty)
    }

    @Test("entries resolve to the new entries")
    func entriesResolveToNewEntries() {
        let replacement = [FAARule(protectedPathPrefix: "/replacement")]
        #expect(ManagedListPreference.entries(replacement).resolved(keeping: previous) == replacement)
    }

    @Test("malformed keeps the previous list")
    func malformedKeepsPrevious() {
        #expect(ManagedListPreference<FAARule>.malformed.resolved(keeping: previous) == previous)
    }
}

// MARK: - Managed FAAPolicy as CEL

/// Loads empty tables. The managed tier is never saved, so a save to any
/// table is a test failure.
private final class FakeEmptyDatabase: PolicyDatabaseProtocol {
    func loadUserRulesResult() -> DatabaseLoadResult<FAARule> { .ok([]) }
    func loadUserAllowlistResult() -> DatabaseLoadResult<AllowlistEntry> { .ok([]) }
    func loadUserAncestorAllowlistResult() -> DatabaseLoadResult<AncestorAllowlistEntry> { .ok([]) }
    func loadUserQuietListResult() -> DatabaseLoadResult<QuietListEntry> { .ok([]) }
    func loadUserJailRulesResult() -> DatabaseLoadResult<JailRule> { .ok([]) }
    func loadUserCELRulesResult() -> DatabaseLoadResult<CELRuleDefinition> { .ok([]) }
    func loadFeatureFlagsResult() -> DatabaseLoadResult<FeatureFlag> { .ok([]) }
    func loadBundleUpdaterSignaturesResult() -> DatabaseLoadResult<BundleUpdaterSignature> { .ok([]) }
    func loadUserDisabledBaselineSigningIDsResult() -> DatabaseLoadResult<String> { .ok([]) }

    func saveUserRuleMigration(_ celRules: [CELRuleDefinition]) -> TransactionOutcome { recordUnexpectedSave("user rule migration"); return .committed }
    func saveUserAllowlist(_ entries: [AllowlistEntry]) { recordUnexpectedSave("user_allowlist") }
    func saveUserAncestorAllowlist(_ entries: [AncestorAllowlistEntry]) { recordUnexpectedSave("user_ancestor_allowlist") }
    func saveUserQuietList(_ entries: [QuietListEntry]) { recordUnexpectedSave("user_quiet_list") }
    func saveUserJailRules(_ rules: [JailRule]) { recordUnexpectedSave("user_jail_rules") }
    func saveUserCELRules(_ rules: [CELRuleDefinition]) { recordUnexpectedSave("user_cel_rules") }
    func saveFeatureFlags(_ flags: [FeatureFlag]) { recordUnexpectedSave("feature_flags") }
    func saveBundleUpdaterSignatures(_ signatures: [BundleUpdaterSignature]) { recordUnexpectedSave("bundle_updater_signatures") }
    func saveUserDisabledBaselineSigningIDs(_ signingIDs: [String]) { recordUnexpectedSave("user_disabled_baseline_allowlist") }
    func saveSignatureIssueResolution(_ resolution: SignatureIssueResolution) { recordUnexpectedSave("signature issue resolution") }

    private func recordUnexpectedSave(_ table: String) {
        Issue.record("FakeEmptyDatabase: unexpected save to \(table)")
    }
}

@Suite("managed FAAPolicy as CEL")
struct ManagedFAAPolicyAsCELTests {
    private let faaID = UUID(uuidString: "7D2D6F72-2F80-4AEC-A208-CC391F5F046B")!
    private let celID = UUID(uuidString: "0845F946-9344-4E5B-9576-884B9CA7D3ED")!

    private func faaPolicyRule() throws -> FAARule {
        try #require(parseManagedPolicyRule([
            "ID": faaID.uuidString,
            "ProtectedPathPrefix": "/opt/managed",
            "AllowedSignatures": ["TEAMID1234:com.example.tool"],
        ]))
    }

    private func celRule() throws -> CELRuleDefinition {
        try #require(parseManagedCELRule([
            "ID": celID.uuidString,
            "Title": "Managed CEL rule",
            "AppliesPath": "/opt/managed-cel",
            "Evaluate": "DENY",
        ]))
    }

    @Test("FAAPolicy rules come before CELRules rules")
    func faaPolicyRulesComeBeforeCELRules() throws {
        let repository = PolicyRepository(database: FakeEmptyDatabase(), managedFAARules: [try faaPolicyRule()], managedCELRules: [try celRule()])

        #expect(repository.policySources().managedRules.map(\.id) == [faaID, celID])
    }

    @Test("an FAAPolicy rule becomes the definition of FAARuleTranslator")
    func faaPolicyRuleBecomesTranslatedDefinition() throws {
        let rule = try faaPolicyRule()
        let repository = PolicyRepository(database: FakeEmptyDatabase(), managedFAARules: [rule])

        #expect(repository.policySources().managedRules == [FAARuleTranslator.definition(for: rule)])
        #expect(repository.managedRules() == [FAARuleTranslator.definition(for: rule)])
    }

    @Test("FAAPolicy present sets the deprecation flag")
    func faaPolicyPresentSetsDeprecationFlag() throws {
        let repository = PolicyRepository(database: FakeEmptyDatabase(), managedFAARules: [try faaPolicyRule()])

        #expect(repository.usesDeprecatedFAAPolicyKey == true)
    }

    @Test("no FAAPolicy rules leaves the flag false")
    func noFAAPolicyRulesLeavesFlagFalse() throws {
        let repository = PolicyRepository(database: FakeEmptyDatabase(), managedCELRules: [try celRule()])

        #expect(repository.usesDeprecatedFAAPolicyKey == false)
    }

    @Test("a resync that removes the FAAPolicy rules clears the deprecation flag")
    func resyncWithoutFAAPolicyClearsFlag() throws {
        let repository = PolicyRepository(database: FakeEmptyDatabase(), managedFAARules: [try faaPolicyRule()])

        repository.resync(
            managedFAARules: [],
            managedCELRules: [],
            managedAllowlist: [],
            managedQuietList: [],
            managedJailRules: [],
            xprotectEntries: [],
            managedDisabledBaselineSigningIDs: [],
            managedAuditLogSensitiveFields: nil,
            managedAuditLogAllowDecisions: nil,
            managedCELEngineManagement: .userSetting
        )

        #expect(repository.usesDeprecatedFAAPolicyKey == false)
        #expect(repository.policySources().managedRules == [])
    }

    @Test("the deprecation notice has the exact text")
    func deprecationNoticeText() {
        #expect(managedFAAPolicyDeprecationNotice == "The FAAPolicy managed preference key is deprecated and will be removed in a later version. Move these rules to the CELRules key.")
    }
}
