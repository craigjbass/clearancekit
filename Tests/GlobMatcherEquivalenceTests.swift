//
//  GlobMatcherEquivalenceTests.swift
//  clearancekitTests
//
//  Pins the path matchers to the recursive implementation they replaced.
//  The Oracle enum is a copy of that implementation.
//

import Testing
import Foundation

@Suite("Glob matcher equivalence")
struct GlobMatcherEquivalenceTests {

    @Test("pathIsProtected returns what the recursive matcher returned for every corpus pair")
    func pathIsProtectedMatchesOracle() {
        var mismatches: [String] = []
        for pattern in Corpus.patterns {
            for path in Corpus.paths(for: pattern) {
                let expected = Oracle.pathIsProtected(path, by: pattern)
                if pathIsProtected(path, by: pattern) != expected {
                    mismatches.append("\(pattern) ~ \(path): expected \(expected)")
                }
            }
        }
        #expect(mismatches.isEmpty, "\(mismatches.prefix(20))")
    }

    @Test("pathContainsProtectedPaths returns what the recursive matcher returned for both parent matching modes")
    func pathContainsProtectedPathsMatchesOracle() {
        var mismatches: [String] = []
        for matching in [DoubleStarParentMatching.allNestedDirectories, .stopAtDoubleStar] {
            for pattern in Corpus.patterns {
                for path in Corpus.paths(for: pattern) {
                    let expected = Oracle.pathContainsProtectedPaths(path, by: pattern, matching: matching)
                    if pathContainsProtectedPaths(path, by: pattern, matching: matching) != expected {
                        mismatches.append("\(matching) \(pattern) ~ \(path): expected \(expected)")
                    }
                }
            }
        }
        #expect(mismatches.isEmpty, "\(mismatches.prefix(20))")
    }

    @Test("globMatches returns what the recursive matcher returned for every component pair")
    func globMatchesMatchesOracle() {
        var mismatches: [String] = []
        for pattern in Corpus.componentPatterns {
            for component in Corpus.components {
                let expected = Oracle.globMatches(string: component, pattern: pattern)
                if globMatches(string: component, pattern: pattern) != expected {
                    mismatches.append("\(pattern) ~ \(component): expected \(expected)")
                }
            }
        }
        #expect(mismatches.isEmpty, "\(mismatches.prefix(20))")
    }

    @Test("many double-star components against a deep path that does not match finish within the bound")
    func pathologicalDoubleStarPatternIsBounded() {
        let pattern = "/**/**/**/**/**/**/**/**/nomatch"
        let path = "/" + (1...Timing.pathComponentCount).map { "level\($0)" }.joined(separator: "/")
        let clock = ContinuousClock()

        let elapsed = clock.measure {
            _ = pathIsProtected(path, by: pattern)
        }

        #expect(elapsed < Timing.bound, "took \(elapsed)")
    }

    @Test("many stars in one component against a long name that does not match finish within the bound")
    func pathologicalStarComponentIsBounded() {
        let pattern = "/a*a*a*a*a*a*a*a*a*a*b"
        let path = "/" + String(repeating: "a", count: Timing.componentLength)
        let clock = ContinuousClock()

        let elapsed = clock.measure {
            _ = pathIsProtected(path, by: pattern)
        }

        #expect(elapsed < Timing.bound, "took \(elapsed)")
    }
}

private enum Timing {
    static let pathComponentCount = 24
    static let componentLength = 24
    static let bound = Duration.milliseconds(50)
}

private enum Corpus {
    static let components = [
        "", "a", "b", "ab", "ba", "aab", "abb", "abc", "a.b", "x.y", "secret", "nomatch",
        ".ssh", "id_ed25519", "id_ed25519.pub", "Cookies.binarycookies", "é", "e\u{301}", "*", "?", "**",
    ]

    static let componentPatterns = [
        "*", "?", "??", "a", "ab", "a*", "*b", "a*b", "*a*", "a?b", "?b", "a??", "*.*", "a*b*c", "**",
        "*?", "?*", "***", "secret", "id_*", "id_*.pub", "é", "e\u{301}", "", "*.binarycookies",
    ]

    static let fixedPaths = [
        "", "/", "/a", "/a/", "/a/b", "/a/b/c", "/a//b", "//a", "/ab", "/a/bc",
        "/etc/pam.d", "/etc/pam.d/sudo", "/etc/pam.dx", "/etc",
        "/Library/Application Support/clearancekit", "/Library/Application Support/clearancekit/db.sqlite",
        "/Users/alice/.ssh/id_ed25519", "/Users/alice/.ssh/id_ed25519.pub", "/Users/alice/Library",
        "/Users/alice/Library/Cookies/Cookies.binarycookies", "/Users", "/Users/alice",
        "/eq/nested/x/glob", "/eq/nested/x/glob/file", "/eq/all-nested/a/b/secret", "/eq/stop-at/secret",
        "/eq/stop-at/a/secret/file", "/eq/stop-at/a", "/eq/all-nested", "/eq",
        "/private/var/folders/zz/abc/T/NSCreateObjectFileImageFromMemory-12345",
        "/private/var/folders/zz/abc/T/com.apple.launchd.tmp", "/private/var/folders",
    ]

    static let patterns: [String] = {
        let shipped = builtinCELRules.map(\.appliesPath) + FAARuleTranslationDecisionTests.handBuiltRules.map(\.protectedPathPrefix)
            + builtInPresets.filter { $0.id == "safari-data-protection" }.flatMap(\.rules).map(\.appliesPath)
        let presetPatternsFromPathTests = [
            "/Library/Audio/Plug-Ins/Components", "/Library/Audio/Plug-Ins/HAL", "/Library/Keychains",
            "/Library/LaunchDaemons", "/private/var/at", "/private/var/folders/**/NSCreateObjectFileImageFromMemory-*",
            "/Users/*/.aws/config", "/Users/*/.aws/credentials", "/Users/*/.docker", "/Users/*/.ssh",
            "/Users/*/Library/Application Support/Firefox", "/Users/*/Library/Caches/Firefox",
            "/Users/*/Library/Cookies/Cookies.binarycookies", "/Users/*/Library/Group Containers/2BUA8C4S2C.com.agilebits",
            "/Users/*/Library/Group Containers/group.com.docker", "/Users/*/Library/Keychains",
            "/Users/*/Library/LaunchAgents", "/Users/*/Library/Spotlight", "/usr/lib/cron",
            "/var/db/dslocal/nodes/Default/users",
        ]
        let handWritten = [
            "/", "", "/**", "/**/", "/*", "/?", "/a/**", "/**/a", "/a/**/b", "/**/**", "/a/**/**/b",
            "/a/*/b/", "/a?/b", "/**/secret/**", "/etc/pam.d/", "/a/b",
        ]
        return Array(Set(shipped + presetPatternsFromPathTests + handWritten + generatedPatterns)).sorted()
    }()

    static func paths(for pattern: String) -> [String] {
        fixedPaths + generatedPaths + instantiations(of: pattern)
    }

    private static let generatedComponentPatterns = ["a", "b", "ab", "*", "?", "a*", "*b", "a?", "**", "*.*"]
    private static let generatedPathComponents = ["a", "b", "ab", "aab", "x.y", "c"]

    private static let generatedPatterns: [String] = {
        var generator = SeededGenerator(seed: 0x5EED_CE1)
        return (0..<400).map { _ in
            let count = Int.random(in: 1...5, using: &generator)
            let parts = (0..<count).map { _ in generatedComponentPatterns.randomElement(using: &generator) ?? "a" }
            let trailing = Bool.random(using: &generator) ? "/" : ""
            return "/" + parts.joined(separator: "/") + trailing
        }
    }()

    private static let generatedPaths: [String] = {
        var generator = SeededGenerator(seed: 0xC0FFEE)
        return (0..<120).map { _ in
            let count = Int.random(in: 0...7, using: &generator)
            let parts = (0..<count).map { _ in generatedPathComponents.randomElement(using: &generator) ?? "a" }
            return "/" + parts.joined(separator: "/")
        }
    }()

    private static func instantiations(of pattern: String) -> [String] {
        let fillings: [(star: String, question: String, doubleStar: String)] = [
            ("x", "q", "d"),
            ("", "q", "d/e"),
            ("abc", "z", "d/e/f"),
        ]
        return fillings.flatMap { filling -> [String] in
            let filled = pattern
                .replacingOccurrences(of: "**", with: filling.doubleStar)
                .replacingOccurrences(of: "*", with: filling.star)
                .replacingOccurrences(of: "?", with: filling.question)
            return [filled, filled + "/child", String(filled.dropLast())]
        }
    }
}

private struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var mixed = state
        mixed = (mixed ^ (mixed >> 30)) &* 0xBF58_476D_1CE4_E5B9
        mixed = (mixed ^ (mixed >> 27)) &* 0x94D0_49BB_1331_11EB
        return mixed ^ (mixed >> 31)
    }
}

private enum Oracle {
    static func pathIsProtected(_ path: String, by pattern: String) -> Bool {
        guard pattern.contains("*") || pattern.contains("?") else {
            let trimmed = pattern.hasSuffix("/") ? String(pattern.dropLast()) : pattern
            guard path.hasPrefix(trimmed) else { return false }
            let rest = path.dropFirst(trimmed.count)
            return rest.isEmpty || rest.hasPrefix("/")
        }
        let pathParts = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let patternParts = pattern.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        return componentPrefixMatches(path: pathParts[...], pattern: patternParts[...])
    }

    private static func componentPrefixMatches(path: ArraySlice<String>, pattern: ArraySlice<String>) -> Bool {
        guard let pat = pattern.first else { return true }
        guard let pathHead = path.first else { return false }
        if pat == "**" {
            let rest = pattern.dropFirst()
            var remaining = path
            while true {
                if componentPrefixMatches(path: remaining, pattern: rest) { return true }
                if remaining.isEmpty { return false }
                remaining = remaining.dropFirst()
            }
        }
        guard globMatches(string: pathHead, pattern: pat) else { return false }
        return componentPrefixMatches(path: path.dropFirst(), pattern: pattern.dropFirst())
    }

    static func pathContainsProtectedPaths(_ path: String, by pattern: String, matching: DoubleStarParentMatching) -> Bool {
        let pathParts = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let patternParts = pattern.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        return componentsLeadIntoPattern(path: pathParts[...], pattern: patternParts[...], matching: matching)
    }

    private static func componentsLeadIntoPattern(path: ArraySlice<String>, pattern: ArraySlice<String>, matching: DoubleStarParentMatching) -> Bool {
        guard let patternHead = pattern.first else { return false }
        guard let pathHead = path.first else { return true }
        if patternHead == "**" {
            switch matching {
            case .allNestedDirectories: return true
            case .stopAtDoubleStar: return false
            }
        }
        guard globMatches(string: pathHead, pattern: patternHead) else { return false }
        return componentsLeadIntoPattern(path: path.dropFirst(), pattern: pattern.dropFirst(), matching: matching)
    }

    static func globMatches(string: String, pattern: String) -> Bool {
        if pattern == "*" { return true }
        if !pattern.contains("*") && !pattern.contains("?") { return string == pattern }
        func match(_ si: String.Index, _ pi: String.Index) -> Bool {
            if pi == pattern.endIndex { return si == string.endIndex }
            if pattern[pi] == "*" {
                var ci = si
                let nextPi = pattern.index(after: pi)
                while true {
                    if match(ci, nextPi) { return true }
                    if ci == string.endIndex { return false }
                    ci = string.index(after: ci)
                }
            }
            guard si < string.endIndex, pattern[pi] == "?" || pattern[pi] == string[si] else { return false }
            return match(string.index(after: si), pattern.index(after: pi))
        }
        return match(string.startIndex, pattern.startIndex)
    }
}
