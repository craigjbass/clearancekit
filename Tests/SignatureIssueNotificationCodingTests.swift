//
//  SignatureIssueNotificationCodingTests.swift
//  clearancekitTests
//

import Foundation
import Testing

private let notificationClasses: [AnyClass] = [SignatureIssueNotification.self, NSData.self]

private func json<Row: Encodable>(_ rows: [Row]) throws -> NSData {
    try JSONEncoder().encode(rows) as NSData
}

private func makeJailRule() -> JailRule {
    JailRule(
        name: "Jailed tool",
        jailedSignature: ProcessSignature(teamID: "TEAM000001", signingID: "com.example.tool"),
        allowedPathPrefixes: ["/Users/alice"]
    )
}

private let advancedModeFlag = FeatureFlag(id: FeatureFlagID.advancedModeEnabled, name: "advanced_mode_enabled", enabled: true)

private let pamCELRule = CELRuleDefinition(
    id: UUID(),
    title: "Protect PAM configuration",
    ruleDescription: "",
    mitreTechniqueIDs: [],
    appliesPath: "/etc/pam.d",
    appliesCondition: nil,
    evaluation: "DENY",
    authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
    tests: []
)

@Suite("SignatureIssueNotification secure coding")
struct SignatureIssueNotificationCodingTests {

    @Test("every table survives a secure-coding round trip")
    func everyTableRoundTrips() throws {
        let jailRule = makeJailRule()
        let notification = SignatureIssueNotification(
            suspectRulesData: try json([FAARule]()),
            suspectAllowlistData: try json([AllowlistEntry]()),
            suspectAncestorAllowlistData: try json([AncestorAllowlistEntry]()),
            suspectQuietListData: try json([QuietListEntry]()),
            suspectJailRulesData: try json([jailRule]),
            suspectBundleUpdaterSignaturesData: try json([BundleUpdaterSignature]()),
            suspectDisabledBaselineSigningIDsData: try json(["com.apple.finder"]),
            suspectFeatureFlagsData: try json([advancedModeFlag]),
            suspectCELRulesData: try json([pamCELRule])
        )

        let archive = try NSKeyedArchiver.archivedData(withRootObject: notification, requiringSecureCoding: true)
        let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(ofClasses: notificationClasses, from: archive) as? SignatureIssueNotification)

        let issue = try PendingSignatureIssue(decoding: decoded)
        #expect(issue.suspectJailRules == [jailRule])
        #expect(issue.suspectDisabledBaselineSigningIDs == ["com.apple.finder"])
        #expect(issue.suspectFeatureFlags == [advancedModeFlag])
        #expect(issue.suspectCELRules == [pamCELRule])
    }

    @Test("a notification from an older opfilter decodes with empty new tables")
    func olderOpfilterNotificationDecodes() throws {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("SignatureIssueNotification", for: OlderOpfilterSignatureIssueNotification.self)
        archiver.encode(OlderOpfilterSignatureIssueNotification(rulesData: try json([rule])), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(ofClasses: notificationClasses, from: archiver.encodedData) as? SignatureIssueNotification)

        let issue = try PendingSignatureIssue(decoding: decoded)
        #expect(issue.suspectRules == [rule])
        #expect(issue.suspectJailRules.isEmpty)
        #expect(issue.suspectAncestorAllowlist.isEmpty)
        #expect(issue.suspectQuietList.isEmpty)
        #expect(issue.suspectBundleUpdaterSignatures.isEmpty)
        #expect(issue.suspectDisabledBaselineSigningIDs.isEmpty)
        #expect(issue.suspectFeatureFlags.isEmpty)
        #expect(issue.suspectCELRules.isEmpty)
    }

    @Test("an older app decodes a notification from a newer opfilter")
    func olderAppDecodesNewerNotification() throws {
        let rule = FAARule(protectedPathPrefix: "/protected")
        let notification = SignatureIssueNotification(
            suspectRulesData: try json([rule]),
            suspectAllowlistData: try json([AllowlistEntry]()),
            suspectAncestorAllowlistData: try json([AncestorAllowlistEntry]()),
            suspectQuietListData: try json([QuietListEntry]()),
            suspectJailRulesData: try json([makeJailRule()]),
            suspectBundleUpdaterSignaturesData: try json([BundleUpdaterSignature]()),
            suspectDisabledBaselineSigningIDsData: try json(["com.apple.finder"]),
            suspectFeatureFlagsData: try json([advancedModeFlag]),
            suspectCELRulesData: try json([pamCELRule])
        )
        let archive = try NSKeyedArchiver.archivedData(withRootObject: notification, requiringSecureCoding: true)

        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: archive)
        unarchiver.setClass(OlderOpfilterSignatureIssueNotification.self, forClassName: "SignatureIssueNotification")
        let decoded = try #require(unarchiver.decodeObject(of: OlderOpfilterSignatureIssueNotification.self, forKey: NSKeyedArchiveRootObjectKey))

        #expect(try JSONDecoder().decode([FAARule].self, from: try #require(decoded.rulesData) as Data) == [rule])
    }

    @Test("suspect data that does not decode throws a decoding error", arguments: [
        "suspectJailRulesData",
        "suspectFeatureFlagsData",
        "suspectCELRulesData",
    ])
    func malformedSuspectDataThrows(coderKey: String) throws {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("SignatureIssueNotification", for: MalformedFieldNotification.self)
        archiver.encode(MalformedFieldNotification(coderKey: coderKey), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let decoded = try #require(try NSKeyedUnarchiver.unarchivedObject(ofClasses: notificationClasses, from: archiver.encodedData) as? SignatureIssueNotification)

        #expect(throws: DecodingError.self) { try PendingSignatureIssue(decoding: decoded) }
    }

    @Test("the suspect feature flags use the coder key suspectFeatureFlagsData")
    func suspectFeatureFlagsCoderKey() throws {
        let flagsData = try json([advancedModeFlag])
        let notification = SignatureIssueNotification(
            suspectRulesData: nil,
            suspectAllowlistData: nil,
            suspectAncestorAllowlistData: nil,
            suspectQuietListData: nil,
            suspectJailRulesData: nil,
            suspectBundleUpdaterSignaturesData: nil,
            suspectDisabledBaselineSigningIDsData: nil,
            suspectFeatureFlagsData: flagsData,
            suspectCELRulesData: nil
        )
        let archive = try NSKeyedArchiver.archivedData(withRootObject: notification, requiringSecureCoding: true)

        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: archive)
        unarchiver.setClass(KeyProbe.self, forClassName: "SignatureIssueNotification")
        let root = try #require(unarchiver.decodeObject(of: [KeyProbe.self], forKey: NSKeyedArchiveRootObjectKey) as? KeyProbe)

        #expect(root.featureFlagsData == flagsData)
    }
}

/// The shape of SignatureIssueNotification before the jail rule, ancestor
/// allowlist, quiet list, bundle updater and disabled baseline fields.
@objc(OlderOpfilterSignatureIssueNotification)
private final class OlderOpfilterSignatureIssueNotification: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    let rulesData: NSData?
    let allowlistData: NSData?

    init(rulesData: NSData) {
        self.rulesData = rulesData
        self.allowlistData = nil
        super.init()
    }

    required init?(coder: NSCoder) {
        rulesData = coder.decodeObject(of: NSData.self, forKey: "suspectRulesData")
        allowlistData = coder.decodeObject(of: NSData.self, forKey: "suspectAllowlistData")
        super.init()
    }

    func encode(with coder: NSCoder) {
        coder.encode(rulesData, forKey: "suspectRulesData")
        coder.encode(allowlistData, forKey: "suspectAllowlistData")
    }
}

/// Archives a SignatureIssueNotification that holds data that is not JSON
/// under one coder key and no data under every other key.
@objc(MalformedFieldNotification)
private final class MalformedFieldNotification: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    let coderKey: String

    init(coderKey: String) {
        self.coderKey = coderKey
        super.init()
    }

    required init?(coder: NSCoder) {
        return nil
    }

    func encode(with coder: NSCoder) {
        coder.encode(Data("not json".utf8) as NSData, forKey: coderKey)
    }
}

/// Reads the archived SignatureIssueNotification by its literal coder key.
@objc(SignatureIssueNotificationKeyProbe)
private final class KeyProbe: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    let featureFlagsData: NSData?

    required init?(coder: NSCoder) {
        featureFlagsData = coder.decodeObject(of: NSData.self, forKey: "suspectFeatureFlagsData")
        super.init()
    }

    func encode(with coder: NSCoder) {
        coder.encode(featureFlagsData, forKey: "suspectFeatureFlagsData")
    }
}
