//
//  WildcardPatternExpansion.swift
//  clearancekit
//

import Foundation

public enum DirectoryListing: Equatable {
    case entries([String])
    case missing
    case unreadable
}

/// Returns the directory whose direct children resolve the first wildcard
/// component of `pattern`. Returns nil when the pattern has no wildcard, or
/// when its first wildcard is `**`, which cannot be expanded.
public func wildcardWatchDirectory(for pattern: String) -> String? {
    let components = pathComponents(of: pattern)
    guard let firstWildcardIndex = components.firstIndex(where: { classify($0) != .literal }) else { return nil }
    guard classify(components[firstWildcardIndex]) == .singleLevelWildcard else { return nil }
    return joinedPath(components[..<firstWildcardIndex])
}

/// Replaces each single-level wildcard component in `pattern` with the matching
/// children that `listDirectory` reports. Expansion stops at a `**` component.
/// An unreadable directory keeps the unexpanded pattern below it, so the caller
/// still covers that subtree.
public func expandWildcardPattern(_ pattern: String, listDirectory: (String) -> DirectoryListing) -> Set<String> {
    expand(resolved: [], remaining: pathComponents(of: pattern)[...], listDirectory: listDirectory)
}

/// Returns the pattern that a new entry at `path` adds when `path` matches the
/// leading components of `pattern` above any `**`. Returns nil otherwise.
public func expandedPatternForNewEntry(at path: String, under pattern: String) -> String? {
    let entryComponents = pathComponents(of: path)
    let patternComponents = pathComponents(of: pattern)
    guard !entryComponents.isEmpty else { return nil }
    guard entryComponents.count <= expandablePrefixLength(of: patternComponents) else { return nil }
    let leadingComponentsMatch = zip(entryComponents, patternComponents).allSatisfy { entry, pattern in
        globMatches(string: entry, pattern: pattern)
    }
    guard leadingComponentsMatch else { return nil }
    return joinedPath(entryComponents + patternComponents.dropFirst(entryComponents.count))
}

private enum PatternComponentKind {
    case literal
    case singleLevelWildcard
    case multiLevelWildcard
}

private let multiLevelWildcard = "**"

private func classify(_ component: String) -> PatternComponentKind {
    if component == multiLevelWildcard { return .multiLevelWildcard }
    if component.contains("*") || component.contains("?") { return .singleLevelWildcard }
    return .literal
}

private func expandablePrefixLength(of patternComponents: [String]) -> Int {
    patternComponents.firstIndex(of: multiLevelWildcard) ?? patternComponents.count
}

private func expand(resolved: [String], remaining: ArraySlice<String>, listDirectory: (String) -> DirectoryListing) -> Set<String> {
    guard let head = remaining.first else { return [joinedPath(resolved)] }
    switch classify(head) {
    case .literal:
        return expand(resolved: resolved + [head], remaining: remaining.dropFirst(), listDirectory: listDirectory)
    case .multiLevelWildcard:
        return [joinedPath(resolved + remaining)]
    case .singleLevelWildcard:
        return expandChildren(of: resolved, matching: head, remaining: remaining.dropFirst(), listDirectory: listDirectory)
    }
}

private func expandChildren(of resolved: [String], matching wildcard: String, remaining: ArraySlice<String>, listDirectory: (String) -> DirectoryListing) -> Set<String> {
    switch listDirectory(joinedPath(resolved)) {
    case .missing:
        return []
    case .unreadable:
        return [joinedPath(resolved + [wildcard] + remaining)]
    case .entries(let names):
        return names
            .filter { globMatches(string: $0, pattern: wildcard) }
            .reduce(into: Set<String>()) { expansions, name in
                expansions.formUnion(expand(resolved: resolved + [name], remaining: remaining, listDirectory: listDirectory))
            }
    }
}

private func pathComponents(of path: String) -> [String] {
    path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
}

private func joinedPath<Components: Sequence>(_ components: Components) -> String where Components.Element == String {
    "/\(components.joined(separator: "/"))"
}
