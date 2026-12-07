//
//  XPCServerRuleSaveOutcomeTests.swift
//  clearancekitTests
//

import Foundation
import Testing

@Suite("XPCServer rule save outcome")
struct XPCServerRuleSaveOutcomeTests {
    @Test("an FAARule save that fails the compile gate replies false")
    func compileFailureRepliesFalse() {
        let outcome = ServerMutationOutcome(ruleSave: .compileFailed(.sourceTooLong(limit: CELLexer.maximumSourceLength)))

        #expect(outcome == .compileFailed)
        #expect(outcome.xpcReply == false)
    }

    @Test("a saved FAARule replies true")
    func savedRepliesTrue() {
        #expect(ServerMutationOutcome(ruleSave: .saved).xpcReply)
    }

    @Test("an FAARule with an existing ID replies false")
    func duplicateIDRepliesFalse() {
        #expect(ServerMutationOutcome(ruleSave: .duplicateID).xpcReply == false)
    }
}
