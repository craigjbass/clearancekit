//
//  CELShadowStreamSession.swift
//  clearancekit
//
//  Decides when the app sends beginCELShadowStream. An opfilter with a different
//  build invalidates the connection when it gets a selector that it does not
//  know, so the session sends nothing until the service build is known and
//  equals the app build (ADR-A11).
//

import Foundation

enum CELShadowStreamAvailability: Equatable {
    case unknown
    case available
    case unavailable

    init(serviceBuild: String, appBuild: String) {
        switch ActiveJailedProcessSource(serviceBuild: serviceBuild, appBuild: appBuild) {
        case .stream: self = .available
        case .fetch: self = .unavailable
        }
    }
}

@MainActor
final class CELShadowStreamSession {
    private let shouldResume: @MainActor () -> Bool
    private let sendBegin: @MainActor () -> Void
    private let sendEnd: @MainActor () -> Void

    private(set) var availability: CELShadowStreamAvailability = .unknown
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
        availability = .unknown
        isWanted = false
        isSubscribed = false
    }

    func serviceBuildReported(serviceBuild: String, appBuild: String) {
        availability = CELShadowStreamAvailability(serviceBuild: serviceBuild, appBuild: appBuild)
        if shouldResume() { isWanted = true }
        subscribeIfPossible()
    }

    private func subscribeIfPossible() {
        guard isWanted, availability == .available, !isSubscribed else { return }
        isSubscribed = true
        sendBegin()
    }
}
