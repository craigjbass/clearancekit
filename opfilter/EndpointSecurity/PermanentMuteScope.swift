//
//  PermanentMuteScope.swift
//  opfilter
//

import EndpointSecurity

/// The targets of the FAA client that generate events whatever the policy.
///
/// "/" for NOTIFY_EXEC keeps the process tree complete while file events stay
/// limited to protected paths. The XProtect path always generates file events.
/// The bundle protection patterns are expanded like policy patterns, so the
/// Applications folder of a user account created after start is covered.
enum PermanentMuteScope {
    static let xprotectPath = "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS"

    static let selection: MuteSelection = [
        MuteTarget(path: "/", kind: .prefix): MutedEventTypes.processExecution,
        MuteTarget(path: xprotectPath, kind: .prefix): MutedEventTypes.xprotectEvents,
    ]

    static let patterns: [String] = BundlePath.protectedPatterns
}
