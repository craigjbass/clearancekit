//
//  PipelineMetricsSnapshotCodingTests.swift
//  clearancekitTests
//

import Foundation
import Testing

private let snapshotClasses: [AnyClass] = [PipelineMetricsSnapshot.self, NSDate.self]

@Suite("PipelineMetricsSnapshot secure coding")
struct PipelineMetricsSnapshotCodingTests {
    @Test("the timestamp survives a secure-coding round trip")
    func timestampRoundTrips() throws {
        let snapshot = PipelineMetricsSnapshot(
            eventBufferEnqueueCount: 1,
            eventBufferDropCount: 2,
            hotPathProcessedCount: 3,
            hotPathRespondedCount: 4,
            slowQueueEnqueueCount: 5,
            slowQueueDropCount: 6,
            slowPathProcessedCount: 7,
            jailEvaluatedCount: 8,
            jailDenyCount: 9,
            shadowEvaluatedCount: 10,
            shadowMismatchCount: 11,
            shadowErrorCount: 12,
            shadowDropCount: 13,
            shadowCompileFailureCount: 14,
            shadowCELOnlyCount: 18,
            shadowEvaluationNanoseconds: 15,
            currentEngineEvaluationNanoseconds: 16,
            activeRuleCount: 17,
            timestamp: Date(timeIntervalSince1970: 1_700_000_000)
        )

        let archive = try NSKeyedArchiver.archivedData(withRootObject: snapshot, requiringSecureCoding: true)
        let decoded = try NSKeyedUnarchiver.unarchivedObject(ofClasses: snapshotClasses, from: archive) as? PipelineMetricsSnapshot

        #expect(decoded?.timestamp == Date(timeIntervalSince1970: 1_700_000_000))
        #expect(decoded?.jailDenyCount == 9)
        #expect(decoded?.shadowEvaluatedCount == 10)
        #expect(decoded?.shadowMismatchCount == 11)
        #expect(decoded?.shadowErrorCount == 12)
        #expect(decoded?.shadowDropCount == 13)
        #expect(decoded?.shadowCompileFailureCount == 14)
        #expect(decoded?.shadowEvaluationNanoseconds == 15)
        #expect(decoded?.currentEngineEvaluationNanoseconds == 16)
        #expect(decoded?.activeRuleCount == 17)
        #expect(decoded?.shadowCELOnlyCount == 18)
    }

    @Test("a payload without shadow counters decodes with zero shadow counters")
    func payloadWithoutShadowCountersDecodesWithZero() {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("PipelineMetricsSnapshot", for: HandBuiltSnapshotWithoutShadowCounters.self)
        archiver.encode(HandBuiltSnapshotWithoutShadowCounters(), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let decoded = try? NSKeyedUnarchiver.unarchivedObject(ofClasses: snapshotClasses, from: archiver.encodedData) as? PipelineMetricsSnapshot

        #expect(decoded?.jailDenyCount == 9)
        #expect(decoded?.shadowEvaluatedCount == 0)
        #expect(decoded?.shadowEvaluationNanoseconds == 0)
        #expect(decoded?.currentEngineEvaluationNanoseconds == 0)
        #expect(decoded?.activeRuleCount == 0)
        #expect(decoded?.shadowCELOnlyCount == 0)
    }

    @Test("a payload without a timestamp does not decode")
    func payloadWithoutTimestampDoesNotDecode() {
        let archiver = NSKeyedArchiver(requiringSecureCoding: true)
        archiver.setClassName("PipelineMetricsSnapshot", for: HandBuiltSnapshotWithoutTimestamp.self)
        archiver.encode(HandBuiltSnapshotWithoutTimestamp(), forKey: NSKeyedArchiveRootObjectKey)
        archiver.finishEncoding()

        let decoded = try? NSKeyedUnarchiver.unarchivedObject(ofClasses: snapshotClasses, from: archiver.encodedData) as? PipelineMetricsSnapshot

        #expect(decoded == nil)
    }
}

@objc(HandBuiltSnapshotWithoutTimestamp)
private final class HandBuiltSnapshotWithoutTimestamp: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    override init() {
        super.init()
    }

    required init?(coder: NSCoder) {
        return nil
    }

    func encode(with coder: NSCoder) {
        coder.encode(Int64(1), forKey: "eventBufferEnqueueCount")
    }
}

@objc(HandBuiltSnapshotWithoutShadowCounters)
private final class HandBuiltSnapshotWithoutShadowCounters: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }

    override init() {
        super.init()
    }

    required init?(coder: NSCoder) {
        return nil
    }

    func encode(with coder: NSCoder) {
        coder.encode(Int64(9), forKey: "jailDenyCount")
        coder.encode(Date(timeIntervalSince1970: 1_700_000_000) as NSDate, forKey: "timestamp")
    }
}
