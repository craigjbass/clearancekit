//
//  MachTime.swift
//  opfilter
//

import Foundation

enum MachTime {
    /// How far before the ES deadline we stop waiting, in nanoseconds.
    static let safetyMarginNanoseconds: UInt64 = 100_000_000 // 100 ms

    /// Timebase ratio, computed once for the process lifetime.
    private static let timebase: mach_timebase_info_data_t = {
        var info = mach_timebase_info_data_t()
        mach_timebase_info(&info)
        return info
    }()

    /// Mach-unit equivalent of `safetyMarginNanoseconds`.
    static let safetyMarginMachUnits: UInt64 = {
        safetyMarginNanoseconds * UInt64(timebase.denom) / UInt64(timebase.numer)
    }()

    /// Time the kernel can take to complete an operation after its AUTH response.
    static let operationSettleNanoseconds: UInt64 = 1_000_000_000 // 1 s

    /// Mach-unit equivalent of `operationSettleNanoseconds`.
    static let operationSettleMachUnits: UInt64 = {
        operationSettleNanoseconds * UInt64(timebase.denom) / UInt64(timebase.numer)
    }()

    static func cutoff(for deadline: UInt64) -> UInt64 {
        guard deadline >= safetyMarginMachUnits else { return 0 }
        return deadline - safetyMarginMachUnits
    }

    static func nanoseconds(from start: UInt64, to end: UInt64) -> UInt64 {
        guard end >= start else { return 0 }
        return (end - start) * UInt64(timebase.numer) / UInt64(timebase.denom)
    }

    static func millisecondsToDeadline(_ deadline: UInt64) -> Int64 {
        let now = mach_absolute_time()
        guard deadline > now else { return 0 }
        let ticks = deadline - now
        let nanos = ticks * UInt64(timebase.numer) / UInt64(timebase.denom)
        return Int64(nanos / 1_000_000)
    }
}
