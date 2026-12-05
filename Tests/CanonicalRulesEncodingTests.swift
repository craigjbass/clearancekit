//
//  CanonicalRulesEncodingTests.swift
//  clearancekitTests
//
//  Pins the byte-level canonical JSON encoding of [FAARule] used by
//  opfilter/Database/Database.swift to compute and verify per-table
//  signatures. The encoder configuration here MUST stay in lock-step
//  with Database.canonicalRulesJSON — these tests catch any drift
//  that would silently invalidate every existing user's signed
//  user_rules row on first launch after upgrade.
//

import Testing
import Foundation

@Suite("Canonical FAARule encoding")
struct CanonicalRulesEncodingTests {

    /// Mirrors Database.canonicalRulesJSON: rules sorted by UUID, JSON
    /// emitted with sorted keys.
    private func canonicalRulesJSON(_ rules: [FAARule]) -> Data {
        let sorted = rules.sorted { $0.id.uuidString < $1.id.uuidString }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try! encoder.encode(sorted)
    }

    // MARK: - Cross-version compatibility

    @Test("v1 (pre-EnforceOnWriteOnly) JSON re-encodes byte-identically")
    func v1JSONReencodesByteIdentical() throws {
        // Hardcoded snapshot of the canonical encoding produced by the
        // build that shipped immediately before issue #130. Forward
        // slashes are escaped as \/ because Database.canonicalRulesJSON
        // uses default JSONEncoder formatting (no .withoutEscapingSlashes).
        // If this string ever needs editing, you are about to invalidate
        // every existing user's signed user_rules — stop and add a
        // migration that re-signs the data instead.
        let v1JSON = #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":["\/usr\/bin\/example"],"allowedSignatures":["apple:com.apple.Safari"],"id":"00000000-0000-0000-0000-000000000001","protectedPathPrefix":"\/Users\/*\/Library\/Safari","source":"user"}]"#

        let decoded = try JSONDecoder().decode([FAARule].self, from: Data(v1JSON.utf8))
        let reencoded = canonicalRulesJSON(decoded)

        #expect(String(data: reencoded, encoding: .utf8) == v1JSON)
    }

    @Test("default-false enforceOnWriteOnly is omitted from canonical JSON")
    func defaultFalseEnforceOnWriteOnlyIsOmitted() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!,
            protectedPathPrefix: "/etc/hosts",
            source: .user,
            allowedProcessPaths: ["/bin/cat"]
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(!json.contains("enforceOnWriteOnly"))
    }

    // MARK: - Round-trip with the new field

    @Test("enforceOnWriteOnly true survives canonical encode/decode")
    func enforceOnWriteOnlyTrueRoundTrips() throws {
        let original = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000002")!,
            protectedPathPrefix: "/etc/pam.d",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.opendirectoryd")],
            enforceOnWriteOnly: true
        )

        let encoded = canonicalRulesJSON([original])
        let decoded = try JSONDecoder().decode([FAARule].self, from: encoded)

        #expect(decoded.count == 1)
        #expect(decoded[0].enforceOnWriteOnly == true)
        #expect(decoded[0] == original)
    }

    @Test("enforceOnWriteOnly true canonical encoding includes the key")
    func enforceOnWriteOnlyTrueCanonicalIncludesKey() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000003")!,
            protectedPathPrefix: "/etc/ssh",
            source: .user,
            enforceOnWriteOnly: true
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(json == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"enforceOnWriteOnly":true,"id":"00000000-0000-0000-0000-000000000003","protectedPathPrefix":"\/etc\/ssh","source":"user"}]"#)
    }

    @Test("default-false requireValidSigning is omitted from canonical JSON")
    func defaultFalseRequireValidSigningIsOmitted() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000004")!,
            protectedPathPrefix: "/etc/hosts",
            source: .user,
            allowedProcessPaths: ["/bin/cat"]
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(!json.contains("requireValidSigning"))
    }

    @Test("requireValidSigning true survives canonical encode/decode")
    func requireValidSigningTrueRoundTrips() throws {
        let original = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000005")!,
            protectedPathPrefix: "/protected",
            source: .user,
            allowedSignatures: [ProcessSignature(teamID: "*", signingID: "*")],
            requireValidSigning: true
        )

        let encoded = canonicalRulesJSON([original])
        let decoded = try JSONDecoder().decode([FAARule].self, from: encoded)

        #expect(decoded.count == 1)
        #expect(decoded[0].requireValidSigning == true)
        #expect(decoded[0] == original)
    }

    @Test("requireValidSigning true canonical encoding includes the key")
    func requireValidSigningTrueCanonicalIncludesKey() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000006")!,
            protectedPathPrefix: "/protected",
            source: .user,
            requireValidSigning: true
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(json == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"id":"00000000-0000-0000-0000-000000000006","protectedPathPrefix":"\/protected","requireValidSigning":true,"source":"user"}]"#)
    }

    @Test("default requiresAuthorization is omitted from canonical JSON")
    func defaultRequiresAuthorizationIsOmitted() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000007")!,
            protectedPathPrefix: "/protected",
            source: .user
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(!json.contains("requiresAuthorization"))
        #expect(!json.contains("authorizedSignatures"))
        #expect(!json.contains("authorizationSessionDuration"))
    }

    @Test("requiresAuthorization true and non-default duration appear in canonical JSON")
    func requiresAuthorizationTrueAppearsInCanonicalJSON() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000008")!,
            protectedPathPrefix: "/protected",
            source: .user,
            requiresAuthorization: true,
            authorizationSessionDuration: 900
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(json == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"authorizationSessionDuration":900,"id":"00000000-0000-0000-0000-000000000008","protectedPathPrefix":"\/protected","requiresAuthorization":true,"source":"user"}]"#)
    }

    @Test("default authorizationSessionDuration (300) is omitted from canonical JSON")
    func defaultAuthorizationSessionDurationIsOmitted() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000009")!,
            protectedPathPrefix: "/protected",
            source: .user,
            requiresAuthorization: true,
            authorizationSessionDuration: 300
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(!json.contains("authorizationSessionDuration"))
    }

    @Test("non-empty authorizedSignatures appear in canonical JSON")
    func authorizedSignaturesAppearInCanonicalJSON() {
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-00000000000A")!,
            protectedPathPrefix: "/protected",
            source: .user,
            authorizedSignatures: [ProcessSignature(teamID: "ABCDE12345", signingID: "com.example.app")]
        )
        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8) ?? ""

        #expect(json == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"authorizedSignatures":["ABCDE12345:com.example.app"],"id":"00000000-0000-0000-0000-00000000000A","protectedPathPrefix":"\/protected","source":"user"}]"#)
    }

    // MARK: - doubleStarParentMatching

    @Test("stored double-star rule JSON re-encodes byte-identically")
    func storedDoubleStarRuleReencodesByteIdentical() throws {
        // Canonical JSON of the In-Memory Code Loading preset rule as builds
        // before doubleStarParentMatching signed it. If this string ever needs
        // editing, existing user_rules signatures stop verifying.
        let storedJSON = #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"enforceOnWriteOnly":true,"id":"7F541614-31BF-4525-803F-794C578771E5","protectedPathPrefix":"\/private\/var\/folders\/**\/NSCreateObjectFileImageFromMemory-*","source":"user"}]"#

        let decoded = try JSONDecoder().decode([FAARule].self, from: Data(storedJSON.utf8))

        #expect(decoded[0].doubleStarParentMatching == .stopAtDoubleStar)
        #expect(String(data: canonicalRulesJSON(decoded), encoding: .utf8) == storedJSON)
    }

    @Test("stored rule without double-star decodes as allNestedDirectories")
    func storedPlainRuleDecodesAsAllNestedDirectories() throws {
        let storedJSON = #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"id":"00000000-0000-0000-0000-000000000001","protectedPathPrefix":"\/Users\/*\/Library\/Safari","source":"user"}]"#

        let decoded = try JSONDecoder().decode([FAARule].self, from: Data(storedJSON.utf8))

        #expect(decoded[0].doubleStarParentMatching == .allNestedDirectories)
    }

    @Test("implied doubleStarParentMatching is omitted from canonical JSON")
    func impliedDoubleStarParentMatchingIsOmitted() {
        let plainRule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-00000000000B")!,
            protectedPathPrefix: "/Users/*/Library/Safari"
        )
        let compatibilityRule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-00000000000C")!,
            protectedPathPrefix: "/a/**/secret",
            doubleStarParentMatching: .stopAtDoubleStar
        )
        let json = String(data: canonicalRulesJSON([plainRule, compatibilityRule]), encoding: .utf8) ?? ""

        #expect(!json.contains("doubleStarParentMatching"))
    }

    @Test("double-star rule with allNestedDirectories writes the key and round-trips")
    func doubleStarRuleWithAllNestedDirectoriesRoundTrips() throws {
        let original = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-00000000000D")!,
            protectedPathPrefix: "/a/**/secret"
        )

        let encoded = canonicalRulesJSON([original])
        let decoded = try JSONDecoder().decode([FAARule].self, from: encoded)

        #expect(String(data: encoded, encoding: .utf8) == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"doubleStarParentMatching":"all_nested_directories","id":"00000000-0000-0000-0000-00000000000D","protectedPathPrefix":"\/a\/**\/secret","source":"user"}]"#)
        #expect(decoded == [original])
    }

    @Test("plain rule with stopAtDoubleStar writes the key and round-trips")
    func plainRuleWithStopAtDoubleStarRoundTrips() throws {
        let original = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-00000000000E")!,
            protectedPathPrefix: "/a/secret",
            doubleStarParentMatching: .stopAtDoubleStar
        )

        let encoded = canonicalRulesJSON([original])
        let decoded = try JSONDecoder().decode([FAARule].self, from: encoded)

        #expect(String(data: encoded, encoding: .utf8) == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"doubleStarParentMatching":"stop_at_double_star","id":"00000000-0000-0000-0000-00000000000E","protectedPathPrefix":"\/a\/secret","source":"user"}]"#)
        #expect(decoded == [original])
    }

    @Test("unknown doubleStarParentMatching value fails to decode")
    func unknownDoubleStarParentMatchingFailsToDecode() {
        let json = #"{"id":"00000000-0000-0000-0000-00000000000F","protectedPathPrefix":"\/a\/**\/secret","doubleStarParentMatching":"sometimes"}"#

        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(FAARule.self, from: Data(json.utf8))
        }
    }

    @Test("rule built with the implied matching encodes like the same rule decoded from stored JSON")
    func impliedMatchingRuleEncodesLikeDecodedStoredRule() throws {
        let storedJSON = #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"enforceOnWriteOnly":true,"id":"7F541614-31BF-4525-803F-794C578771E5","protectedPathPrefix":"\/private\/var\/folders\/**\/NSCreateObjectFileImageFromMemory-*","source":"user"}]"#
        let pattern = "/private/var/folders/**/NSCreateObjectFileImageFromMemory-*"
        let rowRule = FAARule(
            id: UUID(uuidString: "7F541614-31BF-4525-803F-794C578771E5")!,
            protectedPathPrefix: pattern,
            enforceOnWriteOnly: true,
            doubleStarParentMatching: .implied(by: pattern)
        )

        #expect(String(data: canonicalRulesJSON([rowRule]), encoding: .utf8) == storedJSON)
    }

    @Test("stored In-Memory rule JSON without doubleStarParentMatching equals the preset's explicit stop-at-double-star rule")
    func storedInMemoryRuleEqualsPresetRule() throws {
        let pattern = "/private/var/folders/**/NSCreateObjectFileImageFromMemory-*"
        let storedJSON = #"{"id":"7F541614-31BF-4525-803F-794C578771E5","protectedPathPrefix":"\/private\/var\/folders\/**\/NSCreateObjectFileImageFromMemory-*"}"#
        let presetRule = FAARule(
            id: UUID(uuidString: "7F541614-31BF-4525-803F-794C578771E5")!,
            protectedPathPrefix: pattern,
            doubleStarParentMatching: .stopAtDoubleStar
        )

        let decoded = try JSONDecoder().decode(FAARule.self, from: Data(storedJSON.utf8))

        #expect(decoded == presetRule)
    }

    // MARK: - responsibleProcessChecks

    @Test("stored rule without responsibleProcessChecks decodes to the default list")
    func storedRuleWithoutResponsibleProcessChecksDecodesToDefault() throws {
        let storedJSON = #"{"id":"00000000-0000-0000-0000-000000000010","protectedPathPrefix":"\/Users\/*\/goal"}"#

        let decoded = try JSONDecoder().decode(FAARule.self, from: Data(storedJSON.utf8))

        #expect(decoded.responsibleProcessChecks == defaultResponsibleProcessChecks)
    }

    @Test("default responsibleProcessChecks lists the Apple WebKit services and WebContent variants")
    func defaultResponsibleProcessChecksListsWebKitServices() {
        #expect(defaultResponsibleProcessChecks == [
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.GPU"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.CaptivePortal"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.Development"),
            ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.WebContent.EnhancedSecurity"),
        ])
    }

    @Test("empty responsibleProcessChecks writes the key and round-trips as empty")
    func emptyResponsibleProcessChecksRoundTrips() throws {
        let original = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000011")!,
            protectedPathPrefix: "/Users/*/goal",
            responsibleProcessChecks: []
        )

        let encoded = canonicalRulesJSON([original])
        let decoded = try JSONDecoder().decode([FAARule].self, from: encoded)

        #expect(String(data: encoded, encoding: .utf8) == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"id":"00000000-0000-0000-0000-000000000011","protectedPathPrefix":"\/Users\/*\/goal","responsibleProcessChecks":[],"source":"user"}]"#)
        #expect(decoded[0].responsibleProcessChecks == [])
        #expect(decoded == [original])
    }

    @Test("custom responsibleProcessChecks writes the key and round-trips")
    func customResponsibleProcessChecksRoundTrips() throws {
        let original = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000012")!,
            protectedPathPrefix: "/Users/*/goal",
            responsibleProcessChecks: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.WebKit.Networking")]
        )

        let encoded = canonicalRulesJSON([original])
        let decoded = try JSONDecoder().decode([FAARule].self, from: encoded)

        #expect(String(data: encoded, encoding: .utf8) == #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":[],"allowedSignatures":[],"id":"00000000-0000-0000-0000-000000000012","protectedPathPrefix":"\/Users\/*\/goal","responsibleProcessChecks":["apple:com.apple.WebKit.Networking"],"source":"user"}]"#)
        #expect(decoded == [original])
    }

    @Test("default responsibleProcessChecks is omitted and the canonical JSON is unchanged")
    func defaultResponsibleProcessChecksIsOmitted() {
        // Canonical JSON of this rule before responsibleProcessChecks existed.
        // If this string ever needs editing, existing user_rules signatures stop verifying.
        let expectedJSON = #"[{"allowedAncestorProcessPaths":[],"allowedAncestorSignatures":[],"allowedProcessPaths":["\/usr\/bin\/example"],"allowedSignatures":["apple:com.apple.Safari"],"id":"00000000-0000-0000-0000-000000000013","protectedPathPrefix":"\/Users\/*\/Library\/Safari","source":"user"}]"#
        let rule = FAARule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000013")!,
            protectedPathPrefix: "/Users/*/Library/Safari",
            allowedProcessPaths: ["/usr/bin/example"],
            allowedSignatures: [ProcessSignature(teamID: appleTeamID, signingID: "com.apple.Safari")]
        )

        let json = String(data: canonicalRulesJSON([rule]), encoding: .utf8)

        #expect(json == expectedJSON)
        #expect(json?.contains("responsibleProcessChecks") == false)
    }
}
