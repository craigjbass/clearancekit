//
//  ServiceBuildCompatibilityTests.swift
//  clearancekitTests
//

import Testing

@Suite("ServiceBuildCompatibility")
struct ServiceBuildCompatibilityTests {

    @Test("the same build is the same build")
    func sameBuild() {
        #expect(ServiceBuildCompatibility(serviceBuild: "abc123", appBuild: "abc123") == .sameBuild)
    }

    @Test("a build with local changes matches the same commit")
    func localChangesMarkerIsIgnored() {
        #expect(ServiceBuildCompatibility(serviceBuild: "abc123+", appBuild: "abc123") == .sameBuild)
    }

    @Test("a different build is a different build")
    func differentBuild() {
        #expect(ServiceBuildCompatibility(serviceBuild: "def456", appBuild: "abc123") == .differentBuild)
    }

    @Test("an empty service build is unknown")
    func emptyServiceBuildIsUnknown() {
        #expect(ServiceBuildCompatibility(serviceBuild: "", appBuild: "") == .unknown)
    }
}

@Suite("ActiveJailedProcessSource")
struct ActiveJailedProcessSourceTests {

    @Test("the same build uses the stream")
    func sameBuildUsesStream() {
        #expect(ActiveJailedProcessSource(.sameBuild) == .stream)
    }

    @Test("a different build uses the fetch")
    func differentBuildUsesFetch() {
        #expect(ActiveJailedProcessSource(.differentBuild) == .fetch)
    }

    @Test("an unknown service build uses the fetch")
    func unknownServiceBuildUsesFetch() {
        #expect(ActiveJailedProcessSource(.unknown) == .fetch)
    }
}
