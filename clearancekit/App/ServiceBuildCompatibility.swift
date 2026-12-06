//
//  ServiceBuildCompatibility.swift
//  clearancekit
//
//  Says whether opfilter has the same build as the app. An opfilter with a
//  different build invalidates the connection when it gets a selector that it
//  does not know, so the app sends a new selector only to the same build
//  (ADR-A11).
//

import Foundation

enum ServiceBuildCompatibility: Equatable {
    case unknown
    case sameBuild
    case differentBuild

    private static let localChangesMarker = CharacterSet(charactersIn: "+")

    init(serviceBuild: String, appBuild: String) {
        let serviceCommit = Self.commit(of: serviceBuild)
        guard !serviceCommit.isEmpty else {
            self = .unknown
            return
        }
        self = serviceCommit == Self.commit(of: appBuild) ? .sameBuild : .differentBuild
    }

    private static func commit(of build: String) -> String {
        build.trimmingCharacters(in: localChangesMarker)
    }
}
