//
//  CELShadowStreamSession.swift
//  clearancekit
//
//  Decides when the app sends beginCELShadowStream. The session sends nothing
//  until opfilter is known to have the same build as the app (ADR-A11).
//

import Foundation

@MainActor
final class CELShadowStreamSession {
    private let shouldResume: @MainActor () -> Bool
    private let sendBegin: @MainActor () -> Void
    private let sendEnd: @MainActor () -> Void

    private(set) var serviceBuildCompatibility = ServiceBuildCompatibility.unknown
    private var isWanted = false
    private var isSubscribed = false

    init(
        shouldResume: @escaping @MainActor () -> Bool,
        sendBegin: @escaping @MainActor () -> Void,
        sendEnd: @escaping @MainActor () -> Void
    ) {
        self.shouldResume = shouldResume
        self.sendBegin = sendBegin
        self.sendEnd = sendEnd
    }

    func begin() {
        isWanted = true
        subscribeIfPossible()
    }

    func end() {
        isWanted = false
        guard isSubscribed else { return }
        isSubscribed = false
        sendEnd()
    }

    func connectionStarted() {
        serviceBuildCompatibility = .unknown
        isWanted = false
        isSubscribed = false
    }

    func serviceBuildReported(_ compatibility: ServiceBuildCompatibility) {
        serviceBuildCompatibility = compatibility
        if shouldResume() { isWanted = true }
        subscribeIfPossible()
    }

    private func subscribeIfPossible() {
        guard isWanted, serviceBuildCompatibility == .sameBuild, !isSubscribed else { return }
        isSubscribed = true
        sendBegin()
    }
}
