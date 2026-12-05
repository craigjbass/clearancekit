//
//  BundlePathTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("BundlePath")
struct BundlePathTests {
    @Test("/Applications subpath returns bundle root")
    func applicationsSubpath() {
        #expect(
            BundlePath.extract(from: "/Applications/Foo.app/Contents/MacOS/Foo")
            == "/Applications/Foo.app"
        )
    }

    @Test("~/Applications subpath returns the home bundle root")
    func homeApplicationsSubpath() {
        #expect(
            BundlePath.extract(from: "/Users/alice/Applications/Bar.app/Contents/Resources/icon.png")
            == "/Users/alice/Applications/Bar.app"
        )
    }

    @Test("~/Applications of a user account that does not exist on this host returns the bundle root")
    func accountCreatedLaterIsCovered() {
        #expect(
            BundlePath.extract(from: "/Users/account-created-after-start-7F3A/Applications/Bar.app/Contents/MacOS/Bar")
            == "/Users/account-created-after-start-7F3A/Applications/Bar.app"
        )
    }

    @Test("Applications folder of a hidden entry in /Users returns nil")
    func hiddenUsersEntryIsNotCovered() {
        #expect(BundlePath.extract(from: "/Users/.hidden/Applications/Bar.app/Contents/MacOS/Bar") == nil)
    }

    @Test("bundle in a home folder outside Applications returns nil")
    func homeBundleOutsideApplications() {
        #expect(BundlePath.extract(from: "/Users/alice/Downloads/Bar.app/Contents/MacOS/Bar") == nil)
    }

    @Test("folder whose name starts with Applications returns nil")
    func applicationsNamePrefixIsNotCovered() {
        #expect(BundlePath.extract(from: "/Users/alice/ApplicationsOld/Bar.app/Contents/MacOS/Bar") == nil)
    }

    @Test("Applications folder two levels below /Users returns nil")
    func nestedApplicationsFolderIsNotCovered() {
        #expect(BundlePath.extract(from: "/Users/alice/Projects/Applications/Bar.app/Contents/MacOS/Bar") == nil)
    }

    @Test("the protected patterns cover /Applications and the Applications folder of each user")
    func protectedPatterns() {
        #expect(BundlePath.protectedPatterns == ["/Applications", "/Users/*/Applications"])
    }

    @Test("/usr/bin path returns nil")
    func nonBundlePath() {
        #expect(BundlePath.extract(from: "/usr/bin/git") == nil)
    }

    @Test("path that is the bundle root returns itself")
    func bundleRootPath() {
        #expect(
            BundlePath.extract(from: "/Applications/Foo.app")
            == "/Applications/Foo.app"
        )
    }

    @Test("nested .app returns outer .app")
    func nestedApp() {
        #expect(
            BundlePath.extract(from: "/Applications/Foo.app/Contents/PlugIns/Bar.app/Contents/MacOS/Bar")
            == "/Applications/Foo.app"
        )
    }

    @Test("path with no .app component returns nil")
    func noAppComponent() {
        #expect(BundlePath.extract(from: "/Applications/SomeFile.txt") == nil)
    }
}
