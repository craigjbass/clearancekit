//
//  XPCPayloadDecoderTests.swift
//  clearancekitTests
//

import Foundation
import Testing

@Suite("XPC payload decoder")
struct XPCPayloadDecoderTests {
    @Test("a well-formed payload decodes to the requested type")
    func wellFormedPayloadDecodes() {
        let payload = Data(#"["com.example.one","com.example.two"]"#.utf8) as NSData

        let decoded = XPCPayloadDecoder.decode(Set<String>.self, from: payload, operation: "saveUserDisabledBaselineSigningIDs")

        #expect(decoded == ["com.example.one", "com.example.two"])
    }

    @Test("a payload that is not JSON gives no value")
    func nonJSONPayloadGivesNoValue() {
        let payload = Data("not json".utf8) as NSData

        let decoded = XPCPayloadDecoder.decode(Set<String>.self, from: payload, operation: "saveUserDisabledBaselineSigningIDs")

        #expect(decoded == nil)
    }

    @Test("a payload with the wrong shape gives no value")
    func wrongShapePayloadGivesNoValue() {
        let payload = Data(#"{"signingIDs":["com.example.one"]}"#.utf8) as NSData

        let decoded = XPCPayloadDecoder.decode(Set<String>.self, from: payload, operation: "saveUserDisabledBaselineSigningIDs")

        #expect(decoded == nil)
    }
}
