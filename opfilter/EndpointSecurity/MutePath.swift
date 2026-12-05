//
//  MutePath.swift
//  opfilter
//

import EndpointSecurity

/// Returns the literal path prefix to pass to `es_mute_path` for a given pattern.
/// Stops at the first path component that contains a wildcard character.
/// Empty components and a trailing slash are removed, because ES reports
/// paths without them.
func mutePath(for pattern: String) -> String {
    let literalComponents = pattern
        .split(separator: "/", omittingEmptySubsequences: true)
        .prefix { !$0.contains("*") && !$0.contains("?") }
    return "/\(literalComponents.joined(separator: "/"))"
}

enum MuteTargetKind {
    case prefix
    case literal
}

struct MuteTarget: Hashable {
    let path: String
    let kind: MuteTargetKind
}

// A rename or clone of any parent directory moves the protected paths with it,
// so each literal parent must also generate events.
func muteTargets(for pattern: String) -> Set<MuteTarget> {
    let prefix = mutePath(for: pattern)
    let parents = literalParents(of: prefix).map { MuteTarget(path: $0, kind: .literal) }
    return Set([MuteTarget(path: prefix, kind: .prefix)] + parents)
}

typealias MuteSelection = [MuteTarget: Set<es_event_type_t>]

enum MutedEventTypes {
    static let policyFileEvents: Set<es_event_type_t> = [
        ES_EVENT_TYPE_AUTH_OPEN,
        ES_EVENT_TYPE_AUTH_RENAME,
        ES_EVENT_TYPE_AUTH_UNLINK,
        ES_EVENT_TYPE_AUTH_LINK,
        ES_EVENT_TYPE_AUTH_CREATE,
        ES_EVENT_TYPE_AUTH_TRUNCATE,
        ES_EVENT_TYPE_AUTH_COPYFILE,
        ES_EVENT_TYPE_AUTH_READDIR,
        ES_EVENT_TYPE_AUTH_EXCHANGEDATA,
        ES_EVENT_TYPE_AUTH_CLONE,
    ]

    // The events that put a new entry in a directory. A wildcard directory is
    // muted for these only, so new children can be expanded before the
    // operation is allowed, without the open and read volume below it.
    static let namespaceChanges: Set<es_event_type_t> = [
        ES_EVENT_TYPE_AUTH_CREATE,
        ES_EVENT_TYPE_AUTH_RENAME,
        ES_EVENT_TYPE_AUTH_LINK,
        ES_EVENT_TYPE_AUTH_CLONE,
        ES_EVENT_TYPE_AUTH_COPYFILE,
    ]

    static let xprotectEvents: Set<es_event_type_t> = policyFileEvents.union([ES_EVENT_TYPE_NOTIFY_WRITE])

    static let processExecution: Set<es_event_type_t> = [ES_EVENT_TYPE_NOTIFY_EXEC]
}

func merged(_ selections: [MuteSelection]) -> MuteSelection {
    selections.reduce(into: MuteSelection()) { combined, selection in
        combined.merge(selection) { $0.union($1) }
    }
}

/// Mutes each rule up to its first wildcard. Used while the expansion is computed.
func broadMuteSelection(for rules: [FAARule]) -> MuteSelection {
    policyEventSelection(for: rules.map(\.protectedPathPrefix))
}

/// Mutes each expansion of each rule, and watches each wildcard directory for namespace changes.
/// The literal parents of each wildcard directory stay muted even when the rule has no
/// expansion, so a rename that creates a missing parent still generates an event.
func expandedMuteSelection(for rules: [FAARule], listDirectory: (String) -> DirectoryListing) -> MuteSelection {
    let patterns = rules.map(\.protectedPathPrefix)
    let expandedPatterns = patterns.flatMap { expandWildcardPattern($0, listDirectory: listDirectory) }
    let watchSelection = patterns
        .compactMap(wildcardWatchDirectory(for:))
        .reduce(into: MuteSelection()) { selection, directory in
            selection[MuteTarget(path: directory, kind: .prefix)] = MutedEventTypes.namespaceChanges
            for parent in literalParents(of: directory) {
                selection[MuteTarget(path: parent, kind: .literal)] = MutedEventTypes.policyFileEvents
            }
        }
    return merged([policyEventSelection(for: expandedPatterns), watchSelection])
}

/// Mutes the expansions that a new entry at `path` adds to the rules.
func newEntryMuteSelection(at path: String, rules: [FAARule]) -> MuteSelection {
    policyEventSelection(for: rules.compactMap { expandedPatternForNewEntry(at: path, under: $0.protectedPathPrefix) })
}

private func policyEventSelection(for patterns: [String]) -> MuteSelection {
    patterns.reduce(into: MuteSelection()) { selection, pattern in
        for target in muteTargets(for: pattern) {
            selection[target] = MutedEventTypes.policyFileEvents
        }
    }
}

private func literalParents(of path: String) -> [String] {
    let components = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
    return components.indices.map { index in "/" + components[..<index].joined(separator: "/") }
}

extension MuteTargetKind {
    var esMutePathType: es_mute_path_type_t {
        switch self {
        case .prefix: return ES_MUTE_PATH_TYPE_TARGET_PREFIX
        case .literal: return ES_MUTE_PATH_TYPE_TARGET_LITERAL
        }
    }
}
