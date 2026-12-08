//
//  PipelineMetricsSnapshot.swift
//

import Foundation

@objc(PipelineMetricsSnapshot)
public final class PipelineMetricsSnapshot: NSObject, NSSecureCoding {
    public static let supportsSecureCoding = true

    public let eventBufferEnqueueCount: UInt64
    public let eventBufferDropCount: UInt64
    public let hotPathProcessedCount: UInt64
    public let hotPathRespondedCount: UInt64
    public let slowQueueEnqueueCount: UInt64
    public let slowQueueDropCount: UInt64
    public let slowPathProcessedCount: UInt64
    public let jailEvaluatedCount: UInt64
    public let jailDenyCount: UInt64
    public let shadowEvaluatedCount: UInt64
    public let shadowMismatchCount: UInt64
    public let shadowErrorCount: UInt64
    public let shadowDropCount: UInt64
    public let shadowCompileFailureCount: UInt64
    public let shadowCELOnlyCount: UInt64
    public let shadowEvaluationNanoseconds: UInt64
    public let currentEngineEvaluationNanoseconds: UInt64
    public let activeRuleCount: UInt64
    public let ruleAllowsCached: UInt64
    public let ruleAllowsUncached: UInt64
    public let timestamp: Date

    public init(
        eventBufferEnqueueCount: UInt64,
        eventBufferDropCount: UInt64,
        hotPathProcessedCount: UInt64,
        hotPathRespondedCount: UInt64,
        slowQueueEnqueueCount: UInt64,
        slowQueueDropCount: UInt64,
        slowPathProcessedCount: UInt64,
        jailEvaluatedCount: UInt64,
        jailDenyCount: UInt64,
        shadowEvaluatedCount: UInt64,
        shadowMismatchCount: UInt64,
        shadowErrorCount: UInt64,
        shadowDropCount: UInt64,
        shadowCompileFailureCount: UInt64,
        shadowCELOnlyCount: UInt64,
        shadowEvaluationNanoseconds: UInt64,
        currentEngineEvaluationNanoseconds: UInt64,
        activeRuleCount: UInt64,
        ruleAllowsCached: UInt64,
        ruleAllowsUncached: UInt64,
        timestamp: Date
    ) {
        self.eventBufferEnqueueCount = eventBufferEnqueueCount
        self.eventBufferDropCount    = eventBufferDropCount
        self.hotPathProcessedCount   = hotPathProcessedCount
        self.hotPathRespondedCount   = hotPathRespondedCount
        self.slowQueueEnqueueCount   = slowQueueEnqueueCount
        self.slowQueueDropCount      = slowQueueDropCount
        self.slowPathProcessedCount  = slowPathProcessedCount
        self.jailEvaluatedCount      = jailEvaluatedCount
        self.jailDenyCount           = jailDenyCount
        self.shadowEvaluatedCount = shadowEvaluatedCount
        self.shadowMismatchCount = shadowMismatchCount
        self.shadowErrorCount = shadowErrorCount
        self.shadowDropCount = shadowDropCount
        self.shadowCompileFailureCount = shadowCompileFailureCount
        self.shadowCELOnlyCount = shadowCELOnlyCount
        self.shadowEvaluationNanoseconds = shadowEvaluationNanoseconds
        self.currentEngineEvaluationNanoseconds = currentEngineEvaluationNanoseconds
        self.activeRuleCount = activeRuleCount
        self.ruleAllowsCached = ruleAllowsCached
        self.ruleAllowsUncached = ruleAllowsUncached
        self.timestamp               = timestamp
    }

    public required init?(coder: NSCoder) {
        guard let timestamp = coder.decodeObject(of: NSDate.self, forKey: "timestamp") as Date? else { return nil }
        eventBufferEnqueueCount = UInt64(bitPattern: coder.decodeInt64(forKey: "eventBufferEnqueueCount"))
        eventBufferDropCount    = UInt64(bitPattern: coder.decodeInt64(forKey: "eventBufferDropCount"))
        hotPathProcessedCount   = UInt64(bitPattern: coder.decodeInt64(forKey: "hotPathProcessedCount"))
        hotPathRespondedCount   = UInt64(bitPattern: coder.decodeInt64(forKey: "hotPathRespondedCount"))
        slowQueueEnqueueCount   = UInt64(bitPattern: coder.decodeInt64(forKey: "slowQueueEnqueueCount"))
        slowQueueDropCount      = UInt64(bitPattern: coder.decodeInt64(forKey: "slowQueueDropCount"))
        slowPathProcessedCount  = UInt64(bitPattern: coder.decodeInt64(forKey: "slowPathProcessedCount"))
        jailEvaluatedCount      = UInt64(bitPattern: coder.decodeInt64(forKey: "jailEvaluatedCount"))
        jailDenyCount           = UInt64(bitPattern: coder.decodeInt64(forKey: "jailDenyCount"))
        shadowEvaluatedCount = coder.containsValue(forKey: "shadowEvaluatedCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowEvaluatedCount")) : 0
        shadowMismatchCount = coder.containsValue(forKey: "shadowMismatchCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowMismatchCount")) : 0
        shadowErrorCount = coder.containsValue(forKey: "shadowErrorCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowErrorCount")) : 0
        shadowDropCount = coder.containsValue(forKey: "shadowDropCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowDropCount")) : 0
        shadowCompileFailureCount = coder.containsValue(forKey: "shadowCompileFailureCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowCompileFailureCount")) : 0
        shadowCELOnlyCount = coder.containsValue(forKey: "shadowCELOnlyCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowCELOnlyCount")) : 0
        shadowEvaluationNanoseconds = coder.containsValue(forKey: "shadowEvaluationNanoseconds") ? UInt64(bitPattern: coder.decodeInt64(forKey: "shadowEvaluationNanoseconds")) : 0
        currentEngineEvaluationNanoseconds = coder.containsValue(forKey: "currentEngineEvaluationNanoseconds") ? UInt64(bitPattern: coder.decodeInt64(forKey: "currentEngineEvaluationNanoseconds")) : 0
        activeRuleCount = coder.containsValue(forKey: "activeRuleCount") ? UInt64(bitPattern: coder.decodeInt64(forKey: "activeRuleCount")) : 0
        ruleAllowsCached = coder.containsValue(forKey: "ruleAllowsCached") ? UInt64(bitPattern: coder.decodeInt64(forKey: "ruleAllowsCached")) : 0
        ruleAllowsUncached = coder.containsValue(forKey: "ruleAllowsUncached") ? UInt64(bitPattern: coder.decodeInt64(forKey: "ruleAllowsUncached")) : 0
        self.timestamp = timestamp
    }

    public func encode(with coder: NSCoder) {
        coder.encode(Int64(bitPattern: eventBufferEnqueueCount), forKey: "eventBufferEnqueueCount")
        coder.encode(Int64(bitPattern: eventBufferDropCount),    forKey: "eventBufferDropCount")
        coder.encode(Int64(bitPattern: hotPathProcessedCount),   forKey: "hotPathProcessedCount")
        coder.encode(Int64(bitPattern: hotPathRespondedCount),   forKey: "hotPathRespondedCount")
        coder.encode(Int64(bitPattern: slowQueueEnqueueCount),   forKey: "slowQueueEnqueueCount")
        coder.encode(Int64(bitPattern: slowQueueDropCount),      forKey: "slowQueueDropCount")
        coder.encode(Int64(bitPattern: slowPathProcessedCount),  forKey: "slowPathProcessedCount")
        coder.encode(Int64(bitPattern: jailEvaluatedCount),      forKey: "jailEvaluatedCount")
        coder.encode(Int64(bitPattern: jailDenyCount),           forKey: "jailDenyCount")
        coder.encode(Int64(bitPattern: shadowEvaluatedCount), forKey: "shadowEvaluatedCount")
        coder.encode(Int64(bitPattern: shadowMismatchCount), forKey: "shadowMismatchCount")
        coder.encode(Int64(bitPattern: shadowErrorCount), forKey: "shadowErrorCount")
        coder.encode(Int64(bitPattern: shadowDropCount), forKey: "shadowDropCount")
        coder.encode(Int64(bitPattern: shadowCompileFailureCount), forKey: "shadowCompileFailureCount")
        coder.encode(Int64(bitPattern: shadowCELOnlyCount), forKey: "shadowCELOnlyCount")
        coder.encode(Int64(bitPattern: shadowEvaluationNanoseconds), forKey: "shadowEvaluationNanoseconds")
        coder.encode(Int64(bitPattern: currentEngineEvaluationNanoseconds), forKey: "currentEngineEvaluationNanoseconds")
        coder.encode(Int64(bitPattern: activeRuleCount), forKey: "activeRuleCount")
        coder.encode(Int64(bitPattern: ruleAllowsCached), forKey: "ruleAllowsCached")
        coder.encode(Int64(bitPattern: ruleAllowsUncached), forKey: "ruleAllowsUncached")
        coder.encode(timestamp as NSDate,                         forKey: "timestamp")
    }
}
