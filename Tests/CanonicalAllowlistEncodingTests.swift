//
//  CanonicalAllowlistEncodingTests.swift
//  clearancekitTests
//
//  Pins the canonical JSON encoding of [AllowlistEntry] and
//  [AncestorAllowlistEntry] used by opfilter/Database/Database.swift to
//  compute and verify the user_allowlist and user_ancestor_allowlist
//  signatures. A change to this encoding invalidates every signed row.
//

import Testing
import Foundation

@Suite("Canonical allowlist encoding")
struct CanonicalAllowlistEncodingTests {

    private static let signingIDEntryJSON = #"[{"id":"00000000-0000-0000-0000-000000000001","platformBinary":false,"processPath":"","signingID":"com.example.app","teamID":"ABCDE12345"}]"#
    private static let platformPathEntryJSON = #"[{"id":"00000000-0000-0000-0000-000000000002","platformBinary":true,"processPath":"\/usr\/bin\/example","signingID":"","teamID":""}]"#

    private func canonicalJSON<Entry: Encodable>(_ entries: [Entry]) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return String(decoding: try! encoder.encode(entries), as: UTF8.self)
    }

    private func reencoded<Entry: Codable>(_ json: String, as entryType: Entry.Type) throws -> String {
        let entries = try JSONDecoder().decode([Entry].self, from: Data(json.utf8))
        return canonicalJSON(entries)
    }

    @Test("allowlist entry with a signing ID encodes to the pinned JSON")
    func allowlistEntryWithSigningIDEncodesToPinnedJSON() {
        let entry = AllowlistEntry(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!,
            signingID: "com.example.app",
            teamID: "ABCDE12345"
        )

        #expect(canonicalJSON([entry]) == Self.signingIDEntryJSON)
    }

    @Test("ancestor allowlist entry with a platform path encodes to the pinned JSON")
    func ancestorAllowlistEntryWithPlatformPathEncodesToPinnedJSON() {
        let entry = AncestorAllowlistEntry(
            id: UUID(uuidString: "00000000-0000-0000-0000-000000000002")!,
            processPath: "/usr/bin/example",
            platformBinary: true
        )

        #expect(canonicalJSON([entry]) == Self.platformPathEntryJSON)
    }

    @Test("pinned allowlist JSON re-encodes byte-identically")
    func pinnedAllowlistJSONReencodesByteIdentically() throws {
        #expect(try reencoded(Self.signingIDEntryJSON, as: AllowlistEntry.self) == Self.signingIDEntryJSON)
        #expect(try reencoded(Self.platformPathEntryJSON, as: AllowlistEntry.self) == Self.platformPathEntryJSON)
    }

    @Test("pinned ancestor allowlist JSON re-encodes byte-identically")
    func pinnedAncestorAllowlistJSONReencodesByteIdentically() throws {
        #expect(try reencoded(Self.signingIDEntryJSON, as: AncestorAllowlistEntry.self) == Self.signingIDEntryJSON)
        #expect(try reencoded(Self.platformPathEntryJSON, as: AncestorAllowlistEntry.self) == Self.platformPathEntryJSON)
    }
}
