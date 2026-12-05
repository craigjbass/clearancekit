//
//  AppEntitlementsTests.swift
//  clearancekitTests
//
//  The app reads the managed preferences domain. When the app bundle ID is
//  that domain, the sandbox allows the read, and a shared-preference
//  exception for the domain makes the app's own preferences read-only. Only
//  builds with another bundle prefix use the entitlements file with the
//  exception.
//

import Foundation
import Testing

@Suite("App entitlements")
struct AppEntitlementsTests {
    private static let sharedPreferenceReadOnlyKey = "com.apple.security.temporary-exception.shared-preference.read-only"
    private static let defaultEntitlementsPath = "clearancekit/clearancekit.entitlements"
    private static let otherPrefixEntitlementsPath = "clearancekit/clearancekit-managed-preferences-read.entitlements"

    private static func loadEntitlements(_ relativePath: String) throws -> NSDictionary {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent(relativePath)
        let contents = try Data(contentsOf: url)
        let plist = try PropertyListSerialization.propertyList(from: contents, format: nil)
        return try #require(plist as? NSDictionary)
    }

    @Test("the default entitlements have no shared-preference exception, so the app can write its own preferences")
    func defaultEntitlementsHaveNoSharedPreferenceException() throws {
        let entitlements = try Self.loadEntitlements(Self.defaultEntitlementsPath)

        #expect(entitlements[Self.sharedPreferenceReadOnlyKey] == nil)
    }

    @Test("the other-prefix entitlements are the default entitlements plus a read-only exception for the managed domain")
    func otherPrefixEntitlementsAddOnlyTheManagedDomainException() throws {
        let defaultEntitlements = try Self.loadEntitlements(Self.defaultEntitlementsPath)
        let otherPrefixEntitlements = try Self.loadEntitlements(Self.otherPrefixEntitlementsPath)

        let expected = NSMutableDictionary(dictionary: defaultEntitlements)
        expected[Self.sharedPreferenceReadOnlyKey] = ["uk.craigbass.clearancekit"]

        #expect(otherPrefixEntitlements == expected)
        #expect(XPCConstants.managedPreferencesDomain == "uk.craigbass.clearancekit")
    }
}
