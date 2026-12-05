//
//  BundleCodesignCacheCodeSignatureTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import os

@Suite("BundleCodesignCache invalidation on a _CodeSignature access")
struct BundleCodesignCacheCodeSignatureTests {

    private final class FakeSignatureReader: @unchecked Sendable {
        private let readCount = OSAllocatedUnfairLock(initialState: 0)

        var read: (String) -> String? {
            { [readCount] _ in
                readCount.withLock { $0 += 1 }
                return "TEAM123"
            }
        }

        var count: Int { readCount.withLock { $0 } }
    }

    private func makeCache(reader: FakeSignatureReader) -> BundleCodesignCache {
        BundleCodesignCache(
            ttl: 60,
            currentTime: { Date(timeIntervalSince1970: 1_000_000) },
            executableEnumerator: { _ in ["/Applications/Example.app/Contents/MacOS/Example"] },
            signatureReader: reader.read
        )
    }

    @Test("an access under the bundle's _CodeSignature folder evicts the cached signatures")
    func codeSignatureWriteEvictsBundle() {
        let reader = FakeSignatureReader()
        let cache = makeCache(reader: reader)
        _ = cache.signatures(forBundlePath: "/Applications/Example.app")

        cache.invalidateIfInCodeSignatureFolder("/Applications/Example.app/Contents/_CodeSignature/CodeResources")
        _ = cache.signatures(forBundlePath: "/Applications/Example.app")

        #expect(reader.count == 2)
    }

    @Test("an access elsewhere in the bundle keeps the cached signatures")
    func otherBundleWriteKeepsCache() {
        let reader = FakeSignatureReader()
        let cache = makeCache(reader: reader)
        _ = cache.signatures(forBundlePath: "/Applications/Example.app")

        cache.invalidateIfInCodeSignatureFolder("/Applications/Example.app/Contents/Resources/icon.icns")
        _ = cache.signatures(forBundlePath: "/Applications/Example.app")

        #expect(reader.count == 1)
    }

    @Test("a _CodeSignature access in another bundle keeps the cached signatures")
    func otherBundleCodeSignatureWriteKeepsCache() {
        let reader = FakeSignatureReader()
        let cache = makeCache(reader: reader)
        _ = cache.signatures(forBundlePath: "/Applications/Example.app")

        cache.invalidateIfInCodeSignatureFolder("/Applications/Other.app/Contents/_CodeSignature/CodeResources")
        _ = cache.signatures(forBundlePath: "/Applications/Example.app")

        #expect(reader.count == 1)
    }
}
