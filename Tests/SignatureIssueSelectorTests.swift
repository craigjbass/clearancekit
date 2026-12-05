//
//  SignatureIssueSelectorTests.swift
//  clearancekitTests
//

import Foundation
import ObjectiveC
import Testing

@Suite("ServiceProtocol signature issue selectors")
struct SignatureIssueSelectorTests {
    private func protocolDeclares(_ selector: Selector) -> Bool {
        let method = protocol_getMethodDescription(ServiceProtocol.self, selector, true, true)
        return method.name != nil
    }

    @Test("approve and reject are separate selectors")
    func approveAndRejectAreSeparateSelectors() {
        #expect(protocolDeclares(#selector(ServiceProtocol.approveSignatureIssue(withReply:))))
        #expect(protocolDeclares(#selector(ServiceProtocol.rejectSignatureIssue(withReply:))))
    }

    @Test("the old resolve selector stays for one release so an older app can call it")
    func oldResolveSelectorStays() {
        #expect(protocolDeclares(NSSelectorFromString("resolveSignatureIssueWithApproved:withReply:")))
    }
}
