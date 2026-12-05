//
//  TamperAttemptEventCodingTests.swift
//  clearancekitTests
//

import Foundation
import Testing

private let tamperEventClasses: [AnyClass] = [TamperAttemptEvent.self, NSDate.self, NSString.self, NSUUID.self]

@Suite("TamperAttemptEvent secure coding")
struct TamperAttemptEventCodingTests {
    @Test("the event ID survives a secure-coding round trip")
    func eventIDRoundTrips() throws {
        let eventID = UUID(uuidString: "59CBC106-43B6-45EB-9EBD-41851C7C7DA0")!
        let event = TamperAttemptEvent(
            sourcePID: 42,
            sourcePIDVersion: 3,
            teamID: "TEAM1",
            signingID: "com.example.killer",
            esEventType: "signal",
            timestamp: Date(timeIntervalSince1970: 1),
            eventID: eventID
        )

        let archive = try NSKeyedArchiver.archivedData(withRootObject: event, requiringSecureCoding: true)
        let decoded = try NSKeyedUnarchiver.unarchivedObject(ofClasses: tamperEventClasses, from: archive) as? TamperAttemptEvent

        #expect(decoded?.eventID == eventID)
    }

    @Test("a payload without an event ID does not decode")
    func payloadWithoutEventIDDoesNotDecode() {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("TamperAttemptEvent", for: HandBuiltTamperEventWithoutID.self)
        archiver.encode(HandBuiltTamperEventWithoutID(), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let decoded = try? NSKeyedUnarchiver.unarchivedObject(ofClasses: tamperEventClasses, from: archiver.encodedData) as? TamperAttemptEvent

        #expect(decoded == nil)
    }
}

@objc(HandBuiltTamperEventWithoutID)
private final class HandBuiltTamperEventWithoutID: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    override init() {
        super.init()
    }

    required init?(coder: NSCoder) {
        return nil
    }

    func encode(with coder: NSCoder) {
        coder.encode(Date(timeIntervalSince1970: 1) as NSDate, forKey: "timestamp")
        coder.encode("signal" as NSString, forKey: "esEventType")
    }
}
