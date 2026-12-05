//
//  FAARuleDecodingTests.swift
//  clearancekitTests
//

import Foundation
import Testing

@Suite("FAARule decoding")
struct FAARuleDecodingTests {
    private static let ruleID = "37F9681B-99FA-4CEC-AF37-06F21B9758D9"

    private func ruleJSON(adding extraField: String) -> Data {
        Data("""
        {"id":"\(Self.ruleID)","protectedPathPrefix":"/tmp/protected",\(extraField)}
        """.utf8)
    }

    @Test("a field with the wrong type fails the decode", arguments: [
        #""source":"unknown-source""#,
        #""allowedProcessPaths":"/usr/bin/true""#,
        #""allowedSignatures":"apple:com.apple.true""#,
        #""allowedAncestorProcessPaths":7"#,
        #""allowedAncestorSignatures":{}"#,
        #""enforceOnWriteOnly":"yes""#,
        #""requireValidSigning":"yes""#,
        #""authorizedSignatures":"apple:com.apple.true""#,
        #""requiresAuthorization":"yes""#,
        #""authorizationSessionDuration":"five minutes""#,
    ])
    func wrongTypeFailsTheDecode(field: String) {
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(FAARule.self, from: ruleJSON(adding: field))
        }
    }

    @Test("absent optional fields decode to the defaults that the canonical encoder omits")
    func absentFieldsDecodeToDefaults() throws {
        let minimal = Data("""
        {"id":"\(Self.ruleID)","protectedPathPrefix":"/tmp/protected"}
        """.utf8)

        let decoded = try JSONDecoder().decode(FAARule.self, from: minimal)

        #expect(decoded.source == .user)
        #expect(decoded.allowedProcessPaths == [])
        #expect(decoded.allowedSignatures == [])
        #expect(decoded.allowedAncestorProcessPaths == [])
        #expect(decoded.allowedAncestorSignatures == [])
        #expect(decoded.enforceOnWriteOnly == false)
        #expect(decoded.requireValidSigning == false)
        #expect(decoded.authorizedSignatures == [])
        #expect(decoded.requiresAuthorization == false)
        #expect(decoded.authorizationSessionDuration == 300)
    }
}
