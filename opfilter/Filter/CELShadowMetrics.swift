//
//  CELShadowMetrics.swift
//  opfilter
//

struct CELShadowMetrics: Equatable, Sendable {
    var shadowEvaluatedCount: UInt64 = 0
    var shadowMismatchCount: UInt64 = 0
    var shadowErrorCount: UInt64 = 0
    var shadowDropCount: UInt64 = 0
    var shadowCompileFailureCount: UInt64 = 0
    var shadowEvaluationNanoseconds: UInt64 = 0

    static let zero = CELShadowMetrics()
}
