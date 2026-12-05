//
//  MCPListLimitTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("MCPListLimit")
struct MCPListLimitTests {

    @Test("an absent limit uses the default of 200")
    func absentLimitUsesDefault() {
        #expect(MCPListLimit.resolve(requested: nil) == .valid(200))
    }

    @Test("a limit inside 1...1000 is used as given")
    func limitInsideRangeIsUsed() {
        #expect(MCPListLimit.resolve(requested: 1) == .valid(1))
        #expect(MCPListLimit.resolve(requested: 1000) == .valid(1000))
    }

    @Test("a limit outside 1...1000 is rejected")
    func limitOutsideRangeIsRejected() {
        #expect(MCPListLimit.resolve(requested: -1) == .outOfRange(-1))
        #expect(MCPListLimit.resolve(requested: 0) == .outOfRange(0))
        #expect(MCPListLimit.resolve(requested: 1001) == .outOfRange(1001))
        #expect(MCPListLimit.resolve(requested: Int.max) == .outOfRange(Int.max))
    }
}
