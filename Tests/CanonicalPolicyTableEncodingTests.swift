//
//  CanonicalPolicyTableEncodingTests.swift
//  clearancekitTests
//
//  Pins the canonical JSON that opfilter/Database/Database.swift signs for
//  user_jail_rules, feature_flags, user_quiet_list and
//  user_disabled_baseline_allowlist. A change to this encoding invalidates
//  every signed row of the table.
//

import Testing
import Foundation

@Suite("Canonical policy table encoding")
struct CanonicalPolicyTableEncodingTests {

    private static let jailRuleJSON = #"[{"allowedPathPrefixes":["\/Users\/example\/Documents","\/tmp"],"id":"00000000-0000-0000-0000-000000000001","jailedSignature":"ABCDE12345:com.example.app","name":"Example jail","source":"user"}]"#
    private static let featureFlagJSON = #"[{"enabled":true,"id":"F1A90000-0001-0001-0001-000000000001","name":"mcp_server_enabled"}]"#
    private static let quietListEntryJSON = #"[{"id":"00000000-0000-0000-0000-000000000002","platformBinary":false,"processPath":"","signingID":"com.example.noisy","teamID":"ABCDE12345"}]"#
    private static let disabledBaselineJSON = #"["com.apple.a","com.apple.b"]"#

    private func canonicalJSON<Row: Encodable>(_ rows: [Row]) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return String(decoding: try! encoder.encode(rows), as: UTF8.self)
    }

    private func reencoded<Row: Codable>(_ json: String, as rowType: Row.Type) throws -> String {
        canonicalJSON(try JSONDecoder().decode([Row].self, from: Data(json.utf8)))
    }

    @Test("jail rule encodes to the pinned JSON")
    func jailRuleEncodesToPinnedJSON() {
        let rule = JailRule(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!,
            name: "Example jail",
            source: .user,
            jailedSignature: ProcessSignature(teamID: "ABCDE12345", signingID: "com.example.app"),
            allowedPathPrefixes: ["/Users/example/Documents", "/tmp"]
        )

        #expect(canonicalJSON([rule]) == Self.jailRuleJSON)
    }

    @Test("feature flag encodes to the pinned JSON")
    func featureFlagEncodesToPinnedJSON() {
        let flag = FeatureFlag(id: FeatureFlagID.mcpServerEnabled, name: "mcp_server_enabled", enabled: true)

        #expect(canonicalJSON([flag]) == Self.featureFlagJSON)
    }

    @Test("quiet list entry encodes to the pinned JSON")
    func quietListEntryEncodesToPinnedJSON() {
        let entry = QuietListEntry(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000002")!,
            signingID: "com.example.noisy",
            processPath: "",
            platformBinary: false,
            teamID: "ABCDE12345"
        )

        #expect(canonicalJSON([entry]) == Self.quietListEntryJSON)
    }

    @Test("disabled baseline signing IDs encode to the pinned JSON")
    func disabledBaselineEncodesToPinnedJSON() {
        let signingIDs = ["com.apple.b", "com.apple.a"].sorted()

        #expect(String(decoding: try! JSONEncoder().encode(signingIDs), as: UTF8.self) == Self.disabledBaselineJSON)
    }

    @Test("pinned JSON re-encodes byte-identically")
    func pinnedJSONReencodesByteIdentically() throws {
        #expect(try reencoded(Self.jailRuleJSON, as: JailRule.self) == Self.jailRuleJSON)
        #expect(try reencoded(Self.featureFlagJSON, as: FeatureFlag.self) == Self.featureFlagJSON)
        #expect(try reencoded(Self.quietListEntryJSON, as: QuietListEntry.self) == Self.quietListEntryJSON)
    }
}
