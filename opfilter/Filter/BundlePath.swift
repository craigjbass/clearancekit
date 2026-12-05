//
//  BundlePath.swift
//  opfilter
//

import Foundation

enum BundlePath {
    static let protectedPatterns = ["/Applications", "/Users/*/Applications"]

    private static let systemApplicationsPrefix = "/Applications/"
    private static let usersDirectoryPrefix = "/Users/"
    private static let applicationsFolder = "Applications/"
    private static let bundleSuffix = ".app"
    private static let hiddenEntryMarker: Character = "."

    static func extract(from accessPath: String) -> String? {
        guard let applicationsPrefix = applicationsFolderPrefix(of: accessPath) else { return nil }
        let remainder = accessPath.dropFirst(applicationsPrefix.count)
        guard let firstComponent = remainder.split(separator: "/", omittingEmptySubsequences: true).first,
              firstComponent.hasSuffix(bundleSuffix) else { return nil }
        return "\(applicationsPrefix)\(firstComponent)"
    }

    // A user folder is any visible entry of /Users. The match reads no file
    // system, so a user account created after opfilter starts is covered at once.
    private static func applicationsFolderPrefix(of accessPath: String) -> Substring? {
        if accessPath.hasPrefix(systemApplicationsPrefix) {
            return accessPath.prefix(systemApplicationsPrefix.count)
        }
        guard accessPath.hasPrefix(usersDirectoryPrefix) else { return nil }
        let afterUsers = accessPath.dropFirst(usersDirectoryPrefix.count)
        guard let userFolderEnd = afterUsers.firstIndex(of: "/") else { return nil }
        let userFolder = afterUsers[..<userFolderEnd]
        guard let firstCharacter = userFolder.first, firstCharacter != hiddenEntryMarker else { return nil }
        let afterUserFolder = afterUsers[afterUsers.index(after: userFolderEnd)...]
        guard afterUserFolder.hasPrefix(applicationsFolder) else { return nil }
        return accessPath[..<afterUserFolder.index(afterUserFolder.startIndex, offsetBy: applicationsFolder.count)]
    }
}
