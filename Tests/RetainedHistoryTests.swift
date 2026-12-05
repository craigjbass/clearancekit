//
//  RetainedHistoryTests.swift
//  clearancekitTests
//

import Testing

@Suite("RetainedHistory")
struct RetainedHistoryTests {

    @Test("keeps every item of a list under the limit")
    func keepsListUnderLimit() {
        #expect(RetainedHistory.keepingNewest([3, 2, 1], ordered: .newestFirst, limit: 5) == [3, 2, 1])
    }

    @Test("drops the oldest items at the end of a newest-first list")
    func dropsOldestFromNewestFirstList() {
        #expect(RetainedHistory.keepingNewest([5, 4, 3, 2, 1], ordered: .newestFirst, limit: 3) == [5, 4, 3])
    }

    @Test("drops the oldest items at the start of an oldest-first list")
    func dropsOldestFromOldestFirstList() {
        #expect(RetainedHistory.keepingNewest([1, 2, 3, 4, 5], ordered: .oldestFirst, limit: 3) == [3, 4, 5])
    }
}
