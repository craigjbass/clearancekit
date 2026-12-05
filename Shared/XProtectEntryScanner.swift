//
//  XProtectEntryScanner.swift
//  Shared
//
//  File-system adapter. It is in Shared because opfilter and the app both
//  call it.
//

import Foundation

/// Scans the XProtect bundle's MacOS directory at runtime and returns one
/// platform-binary allowlist entry per executable found. Called on opfilter
/// startup (and resync) so newly-shipped XProtect remediators are picked up
/// automatically after an XProtect update, without a clearancekit update.
public func enumerateXProtectEntries() -> [AllowlistEntry] {
    let macosDir = URL(fileURLWithPath: "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS")
    guard let items = try? FileManager.default.contentsOfDirectory(
        at: macosDir,
        includingPropertiesForKeys: [.isRegularFileKey],
        options: .skipsHiddenFiles
    ) else { return [] }
    return items.compactMap { url -> AllowlistEntry? in
        guard (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true else { return nil }
        return AllowlistEntry(processPath: url.path, platformBinary: true)
    }.sorted { $0.processPath < $1.processPath }
}
