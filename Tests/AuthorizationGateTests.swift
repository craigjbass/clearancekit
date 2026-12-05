//
//  AuthorizationGateTests.swift
//  clearancekitTests
//

import Foundation
import Testing
import os

@Suite("AuthorizationGate session store")
struct AuthorizationGateTests {
    @Test("no session — hasActiveSession is false")
    func emptyStoreReportsNoSession() {
        let gate = AuthorizationGate(now: Date.init)
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == false)
    }

    @Test("after createSession — active")
    func createdSessionIsActive() {
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == true)
    }

    @Test("touchSession keeps session alive")
    func touchedSessionStaysActive() {
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        gate.touchSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets")
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == true)
    }

    @Test("session expires after its duration")
    func expiredSessionIsInactive() {
        let clock = FakeClock(now: Date(timeIntervalSince1970: 1_000))
        let gate = AuthorizationGate(now: clock.read)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        clock.advance(by: 60)
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == false)
    }

    @Test("session is still active one second before its duration ends")
    func sessionBeforeExpiryIsActive() {
        let clock = FakeClock(now: Date(timeIntervalSince1970: 1_000))
        let gate = AuthorizationGate(now: clock.read)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        clock.advance(by: 59)
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == true)
    }

    @Test("touchSession restarts the session duration from the clock time")
    func touchRestartsDurationFromClock() {
        let clock = FakeClock(now: Date(timeIntervalSince1970: 1_000))
        let gate = AuthorizationGate(now: clock.read)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        clock.advance(by: 50)
        gate.touchSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets")
        clock.advance(by: 50)
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == true)
    }

    @Test("sessions are keyed by teamID, signingID, parentPID, parentPIDVersion, ancestors, and prefix")
    func distinctKeysAreIndependent() {
        let gate = AuthorizationGate(now: Date.init)
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        // Different parent — different shell, no session
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 99, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == false)
        // Different parent PID version — different instance of same parent process
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 2, ancestors: [], prefix: "/Secrets") == false)
        // Different ancestor chain
        let ancestors = [AncestorInfo(path: "/Applications/Terminal.app/Contents/MacOS/Terminal", teamID: "apple", signingID: "com.apple.Terminal")]
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: ancestors, prefix: "/Secrets") == false)
        // Different signing identity
        #expect(gate.hasActiveSession(teamID: "ZZZZZ99999", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == false)
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.other.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == false)
        // Different rule prefix
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Other") == false)
    }

    @Test("same ancestry chain re-uses session")
    func sameAncestryChainReusesSession() {
        let gate = AuthorizationGate(now: Date.init)
        let ancestors = [AncestorInfo(path: "/Applications/Terminal.app/Contents/MacOS/Terminal", teamID: "apple", signingID: "com.apple.Terminal")]
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: ancestors, prefix: "/Secrets", duration: 60)
        // Same ancestry — session hit
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: ancestors, prefix: "/Secrets") == true)
    }

    @Test("same app re-launched from same parent inherits session")
    func sameParentInheritsSession() {
        let gate = AuthorizationGate(now: Date.init)
        // First invocation authorizes
        gate.createSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets", duration: 60)
        // Second invocation from same parent — session hit even though it has a different pid
        #expect(gate.hasActiveSession(teamID: "ABCDE12345", signingID: "com.example.app", parentPID: 50, parentPIDVersion: 1, ancestors: [], prefix: "/Secrets") == true)
    }

    private final class FakeClock: @unchecked Sendable {
        private let current: OSAllocatedUnfairLock<Date>

        init(now: Date) {
            current = OSAllocatedUnfairLock(initialState: now)
        }

        var read: @Sendable () -> Date {
            { [current] in current.withLock { $0 } }
        }

        func advance(by seconds: TimeInterval) {
            current.withLock { $0 = $0.addingTimeInterval(seconds) }
        }
    }
}
