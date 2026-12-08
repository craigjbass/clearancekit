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
            ruleAllowsCached: 21,
            ruleAllowsUncached: 22,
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

    @Test("rule allow cache counters survive a secure-coding round trip")
    func ruleAllowCountersRoundTrip() throws {
        let snapshot = PipelineMetricsSnapshot(
            eventBufferEnqueueCount: 0, eventBufferDropCount: 0, hotPathProcessedCount: 0, hotPathRespondedCount: 0,
            slowQueueEnqueueCount: 0, slowQueueDropCount: 0, slowPathProcessedCount: 0, jailEvaluatedCount: 0,
            jailDenyCount: 0, shadowEvaluatedCount: 0, shadowMismatchCount: 0, shadowErrorCount: 0, shadowDropCount: 0,
            shadowCompileFailureCount: 0, shadowCELOnlyCount: 0, shadowEvaluationNanoseconds: 0,
            currentEngineEvaluationNanoseconds: 0, activeRuleCount: 0,
            ruleAllowsCached: 21, ruleAllowsUncached: 22,
            timestamp: Date(timeIntervalSince1970: 1_700_000_000)
        )

        let archive = try NSKeyedArchiver.archivedData(withRootObject: snapshot, requiringSecureCoding: true)
        let decoded = try NSKeyedUnarchiver.unarchivedObject(ofClasses: snapshotClasses, from: archive) as? PipelineMetricsSnapshot

        #expect(decoded?.ruleAllowsCached == 21)
        #expect(decoded?.ruleAllowsUncached == 22)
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
        #expect(decoded?.ruleAllowsCached == 0)
        #expect(decoded?.ruleAllowsUncached == 0)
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
