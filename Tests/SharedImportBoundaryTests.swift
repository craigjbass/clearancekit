//
//  SharedImportBoundaryTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("Shared import boundary")
struct SharedImportBoundaryTests {
    private static let bannedModules: Set<String> = ["EndpointSecurity", "AppKit", "SwiftUI", "SQLite3", "Network"]

    private static let sharedDirectory = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Shared")

    @Test("Shared/ contains Swift sources to scan")
    func sharedContainsSwiftSources() throws {
        let sources = try Self.swiftSources(in: Self.sharedDirectory)
        #expect(!sources.isEmpty)
    }

    @Test("no file in Shared/ imports a banned framework")
    func noSharedFileImportsBannedFramework() throws {
        let violations = try Self.swiftSources(in: Self.sharedDirectory).flatMap { source in
            try Self.importedModules(in: source)
                .filter(Self.bannedModules.contains)
                .map { "\(source.lastPathComponent) imports \($0)" }
        }
        #expect(violations == [])
    }

    @Test("the import scanner detects attributed and kind-qualified imports")
    func scannerDetectsImportForms() {
        let source = """
        import Foundation
        @preconcurrency import SwiftUI
        @_implementationOnly import SQLite3
        import struct Network.NWEndpoint
          import AppKit
        // import EndpointSecurity
        let importantValue = 1
        """
        #expect(Self.importedModules(inSourceText: source) == ["Foundation", "SwiftUI", "SQLite3", "Network", "AppKit"])
    }

    private static func swiftSources(in directory: URL) throws -> [URL] {
        try FileManager.default
            .contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
    }

    private static func importedModules(in source: URL) throws -> [String] {
        importedModules(inSourceText: try String(contentsOf: source, encoding: .utf8))
    }

    private static func importedModules(inSourceText text: String) -> [String] {
        let importLine = /^\s*(?:@\w+\s+)*import\s+(?:(?:struct|class|enum|protocol|typealias|func|var|let)\s+)?(\w+)/
        return text.split(separator: "\n").compactMap { line in
            line.firstMatch(of: importLine).map { String($0.1) }
        }
    }
}
