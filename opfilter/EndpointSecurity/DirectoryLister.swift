//
//  DirectoryLister.swift
//  opfilter
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "directory-lister")

private let currentDirectoryEntry = "."
private let parentDirectoryEntry = ".."

func listDirectoryEntries(_ path: String) -> DirectoryListing {
    guard let directory = opendir(path) else {
        return listingForOpenFailure(errno, path: path)
    }
    defer { closedir(directory) }
    var names: [String] = []
    while let entry = readdir(directory) {
        let name = entryName(entry)
        guard name != currentDirectoryEntry, name != parentDirectoryEntry else { continue }
        names.append(name)
    }
    return .entries(names)
}

private func listingForOpenFailure(_ errorNumber: Int32, path: String) -> DirectoryListing {
    switch errorNumber {
    case ENOENT, ENOTDIR:
        return .missing
    default:
        logger.error("Cannot list \(path, privacy: .private(mask: .hash)): errno \(errorNumber)")
        return .unreadable
    }
}

private func entryName(_ entry: UnsafeMutablePointer<dirent>) -> String {
    withUnsafePointer(to: entry.pointee.d_name) { namePointer in
        namePointer.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: entry.pointee.d_name)) {
            String(cString: $0)
        }
    }
}
