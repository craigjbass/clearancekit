//
//  RunningProcessInfoCodingTests.swift
//  clearancekitTests
//

import Testing
import Foundation

private let runningProcessInfoClasses: [AnyClass] = [RunningProcessInfo.self, NSArray.self, NSString.self]

@Suite("RunningProcessInfo secure coding")
struct RunningProcessInfoCodingTests {

    private func processInfo(lifecycle: ProcessLifecycle) -> RunningProcessInfo {
        RunningProcessInfo(
            pid: 300,
            pidVersion: 4,
            parentPID: 1,
            parentPIDVersion: 1,
            path: "/bin/sleep",
            teamID: "apple",
            signingID: "com.apple.sleep",
            uid: 501,
            gid: 20,
            lifecycle: lifecycle
        )
    }

    private func roundTrip(_ info: RunningProcessInfo) throws -> RunningProcessInfo? {
        let archive = try NSKeyedArchiver.archivedData(withRootObject: info, requiringSecureCoding: true)
        return try NSKeyedUnarchiver.unarchivedObject(ofClasses: runningProcessInfoClasses, from: archive) as? RunningProcessInfo
    }

    @Test("exited lifecycle survives a secure-coding round trip")
    func exitedLifecycleRoundTrips() throws {
        #expect(try roundTrip(processInfo(lifecycle: .exited))?.lifecycle == .exited)
    }

    @Test("running lifecycle survives a secure-coding round trip")
    func runningLifecycleRoundTrips() throws {
        #expect(try roundTrip(processInfo(lifecycle: .running))?.lifecycle == .running)
    }

    @Test("lifecycle wire values stay fixed")
    func lifecycleWireValues() {
        #expect(ProcessLifecycle.running.rawValue == 0)
        #expect(ProcessLifecycle.exited.rawValue == 1)
    }

    @Test("a lifecycle value from a newer opfilter keeps the record as unrecognized")
    func unknownLifecycleKeepsTheRecord() throws {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("RunningProcessInfo", for: HandBuiltRunningProcessInfo.self)
        archiver.encode(HandBuiltRunningProcessInfo(lifecycleValue: 7), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let decoded = try NSKeyedUnarchiver.unarchivedObject(ofClasses: runningProcessInfoClasses, from: archiver.encodedData) as? RunningProcessInfo

        #expect(decoded?.path == "/bin/sleep")
        #expect(decoded?.lifecycle == .unrecognized)
    }
}

@objc(HandBuiltRunningProcessInfo)
private final class HandBuiltRunningProcessInfo: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    private let lifecycleValue: Int

    init(lifecycleValue: Int) {
        self.lifecycleValue = lifecycleValue
        super.init()
    }

    required init?(coder: NSCoder) {
        return nil
    }

    func encode(with coder: NSCoder) {
        coder.encode("/bin/sleep" as NSString, forKey: "path")
        coder.encode(lifecycleValue, forKey: "lifecycle")
    }
}
