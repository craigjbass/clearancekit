//
//  WildcardPatternExpansionTests.swift
//  clearancekitTests
//

import Testing

@Suite("wildcardWatchDirectory")
struct WildcardWatchDirectoryTests {
    @Test("literal pattern has no watch directory")
    func literalPatternHasNoWatchDirectory() {
        #expect(wildcardWatchDirectory(for: "/Users/alice/Library/Mail") == nil)
    }

    @Test("single-level wildcard is watched at its parent directory")
    func singleLevelWildcardIsWatchedAtParent() {
        #expect(wildcardWatchDirectory(for: "/Users/*/Library/Mail") == "/Users")
    }

    @Test("only the first wildcard sets the watch directory")
    func onlyFirstWildcardSetsWatchDirectory() {
        #expect(wildcardWatchDirectory(for: "/Users/*/Library/*/Cookies") == "/Users")
    }

    @Test("partial-component wildcard is watched at its parent directory")
    func partialComponentWildcardIsWatched() {
        #expect(wildcardWatchDirectory(for: "/Volumes/Backup?/data") == "/Volumes")
    }

    @Test("pattern that starts its wildcards with a double star has no watch directory")
    func leadingDoubleStarHasNoWatchDirectory() {
        #expect(wildcardWatchDirectory(for: "/a/**/file.txt") == nil)
    }

    @Test("wildcard directly below the root is watched at the root")
    func wildcardBelowRootIsWatchedAtRoot() {
        #expect(wildcardWatchDirectory(for: "/*/secret") == "/")
    }
}

@Suite("expandWildcardPattern")
struct ExpandWildcardPatternTests {
    private struct FakeFileSystem {
        let listings: [String: DirectoryListing]

        func list(_ directory: String) -> DirectoryListing {
            listings[directory] ?? .missing
        }
    }

    @Test("literal pattern expands to itself without listing")
    func literalPatternExpandsToItself() {
        let fileSystem = FakeFileSystem(listings: [:])
        #expect(expandWildcardPattern("/Users/alice/Library/Mail", listDirectory: fileSystem.list) == ["/Users/alice/Library/Mail"])
    }

    @Test("single-level wildcard expands to each child")
    func singleLevelWildcardExpandsToEachChild() {
        let fileSystem = FakeFileSystem(listings: ["/Users": .entries(["alice", "bob"])])
        #expect(expandWildcardPattern("/Users/*/Library/Mail", listDirectory: fileSystem.list) == [
            "/Users/alice/Library/Mail",
            "/Users/bob/Library/Mail",
        ])
    }

    @Test("partial-component wildcard expands only to matching children")
    func partialComponentWildcardExpandsToMatchingChildren() {
        let fileSystem = FakeFileSystem(listings: ["/Volumes": .entries(["Backup1", "Backup22", "Data"])])
        #expect(expandWildcardPattern("/Volumes/Backup?/data", listDirectory: fileSystem.list) == ["/Volumes/Backup1/data"])
    }

    @Test("wildcards at several levels expand level by level")
    func severalLevelsExpandLevelByLevel() {
        let fileSystem = FakeFileSystem(listings: [
            "/Users": .entries(["alice", "bob"]),
            "/Users/alice/Library": .entries(["Safari", "Mail"]),
            "/Users/bob/Library": .entries(["Safari"]),
        ])
        #expect(expandWildcardPattern("/Users/*/Library/*/Cookies", listDirectory: fileSystem.list) == [
            "/Users/alice/Library/Safari/Cookies",
            "/Users/alice/Library/Mail/Cookies",
            "/Users/bob/Library/Safari/Cookies",
        ])
    }

    @Test("missing directory produces no expansion below it")
    func missingDirectoryProducesNoExpansion() {
        let fileSystem = FakeFileSystem(listings: ["/Users": .entries(["alice"])])
        #expect(expandWildcardPattern("/Users/*/Library/*/Cookies", listDirectory: fileSystem.list).isEmpty)
    }

    @Test("unreadable directory keeps the unexpanded pattern below it")
    func unreadableDirectoryKeepsUnexpandedPattern() {
        let fileSystem = FakeFileSystem(listings: [
            "/Users": .entries(["alice"]),
            "/Users/alice/Library": .unreadable,
        ])
        #expect(expandWildcardPattern("/Users/*/Library/*/Cookies", listDirectory: fileSystem.list) == [
            "/Users/alice/Library/*/Cookies",
        ])
    }

    @Test("double star stops expansion and keeps the rest of the pattern")
    func doubleStarStopsExpansion() {
        let fileSystem = FakeFileSystem(listings: ["/Users": .entries(["alice"])])
        #expect(expandWildcardPattern("/Users/*/src/**/secret", listDirectory: fileSystem.list) == [
            "/Users/alice/src/**/secret",
        ])
    }
}

@Suite("expandedPatternForNewEntry")
struct ExpandedPatternForNewEntryTests {
    @Test("new child of the watch directory expands the rest of the pattern")
    func newChildOfWatchDirectoryExpands() {
        #expect(expandedPatternForNewEntry(at: "/Users/carol", under: "/Users/*/Library/Mail") == "/Users/carol/Library/Mail")
    }

    @Test("new entry at a deeper wildcard level expands the rest of the pattern")
    func newEntryAtDeeperWildcardLevelExpands() {
        #expect(expandedPatternForNewEntry(at: "/Users/alice/Library/Notes", under: "/Users/*/Library/*/Cookies") == "/Users/alice/Library/Notes/Cookies")
    }

    @Test("new literal intermediate directory keeps the wildcards below it")
    func newLiteralIntermediateKeepsWildcards() {
        #expect(expandedPatternForNewEntry(at: "/Users/alice/Library", under: "/Users/*/Library/*/Cookies") == "/Users/alice/Library/*/Cookies")
    }

    @Test("entry whose name does not match the wildcard component is ignored")
    func nonMatchingNameIsIgnored() {
        #expect(expandedPatternForNewEntry(at: "/Volumes/Data", under: "/Volumes/Backup?/data") == nil)
    }

    @Test("entry outside the pattern is ignored")
    func entryOutsidePatternIsIgnored() {
        #expect(expandedPatternForNewEntry(at: "/Users/alice/Documents/x", under: "/Users/*/Library/Mail") == nil)
    }

    @Test("entry deeper than the pattern is ignored")
    func entryDeeperThanPatternIsIgnored() {
        #expect(expandedPatternForNewEntry(at: "/Users/alice/Library/Mail/V10", under: "/Users/*/Library/Mail") == nil)
    }

    @Test("entry below a double star is ignored")
    func entryBelowDoubleStarIsIgnored() {
        #expect(expandedPatternForNewEntry(at: "/Users/alice/src/project", under: "/Users/*/src/**/secret") == nil)
    }

    @Test("entry above the double star expands up to it")
    func entryAboveDoubleStarExpands() {
        #expect(expandedPatternForNewEntry(at: "/Users/alice", under: "/Users/*/src/**/secret") == "/Users/alice/src/**/secret")
    }

    @Test("root is ignored")
    func rootIsIgnored() {
        #expect(expandedPatternForNewEntry(at: "/", under: "/*/secret") == nil)
    }
}
