//
//  CELShadowStreamSessionTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("CELShadowStreamSession")
@MainActor
struct CELShadowStreamSessionTests {

    private final class FakeStreamSender {
        var beginCount = 0
        var endCount = 0
        var screenIsActive = false
    }

    private let sender = FakeStreamSender()
    private let appBuild = "abc123"

    private func makeSession() -> CELShadowStreamSession {
        let sender = sender
        return CELShadowStreamSession(
            shouldResume: { sender.screenIsActive },
            sendBegin: { sender.beginCount += 1 },
            sendEnd: { sender.endCount += 1 }
        )
    }

    @Test("the same build sends begin when the screen asks")
    func sameBuildSendsBegin() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)

        session.begin()

        #expect(sender.beginCount == 1)
    }

    @Test("a different build never sends begin or end")
    func differentBuildSendsNothing() {
        let session = makeSession()
        sender.screenIsActive = true
        session.serviceBuildReported(serviceBuild: "def456", appBuild: appBuild)

        session.begin()
        session.end()

        #expect(sender.beginCount == 0)
        #expect(sender.endCount == 0)
        #expect(session.availability == .unavailable)
    }

    @Test("an unknown service build never sends begin")
    func unknownServiceBuildSendsNothing() {
        let session = makeSession()
        sender.screenIsActive = true
        session.serviceBuildReported(serviceBuild: "", appBuild: "")

        session.begin()

        #expect(sender.beginCount == 0)
    }

    @Test("begin before the service build is known waits for the build")
    func beginWaitsForServiceBuild() {
        let session = makeSession()

        session.begin()
        #expect(sender.beginCount == 0)

        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)
        #expect(sender.beginCount == 1)
    }

    @Test("a second begin does not send a second subscription")
    func secondBeginIsIgnored() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)

        session.begin()
        session.begin()

        #expect(sender.beginCount == 1)
    }

    @Test("end sends only after a subscription")
    func endSendsOnlyAfterSubscription() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)

        session.end()
        #expect(sender.endCount == 0)

        session.begin()
        session.end()
        #expect(sender.endCount == 1)
    }

    @Test("a reconnect with the screen active subscribes again")
    func reconnectResumesWhenScreenIsActive() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)
        session.begin()

        session.connectionStarted()
        sender.screenIsActive = true
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)

        #expect(sender.beginCount == 2)
    }

    @Test("a reconnect with the screen not active does not subscribe")
    func reconnectDoesNotResumeWhenScreenIsNotActive() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)
        session.begin()

        session.connectionStarted()
        sender.screenIsActive = false
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)

        #expect(sender.beginCount == 1)
    }

    @Test("a reconnect to a different build does not subscribe")
    func reconnectToDifferentBuildDoesNotResume() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)
        session.begin()

        session.connectionStarted()
        sender.screenIsActive = true
        session.serviceBuildReported(serviceBuild: "def456", appBuild: appBuild)

        #expect(sender.beginCount == 1)
    }

    @Test("begin after a reset and before the build is reported sends nothing")
    func beginAfterResetWaitsForBuild() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)
        session.begin()

        session.connectionStarted()
        session.begin()

        #expect(sender.beginCount == 1)
    }

    @Test("end after a reset sends nothing")
    func endAfterResetSendsNothing() {
        let session = makeSession()
        session.serviceBuildReported(serviceBuild: appBuild, appBuild: appBuild)
        session.begin()

        session.connectionStarted()
        session.end()

        #expect(sender.endCount == 0)
    }
}
