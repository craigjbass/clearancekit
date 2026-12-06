//
//  RetainedHistory.swift
//  clearancekit
//

/// Limits for the event and metrics history that the app keeps in memory.
enum RetainedHistory {
    enum Order {
        case newestFirst
        case oldestFirst
    }

    /// Ten times the history that opfilter keeps and sends on connect.
    static let maximumFolderOpenEvents = 10_000
    static let maximumTamperEvents = 1_000
    /// One snapshot each second for one minute, plus the current snapshot.
    static let maximumMetricsSnapshots = 61
    /// The size of the buffer that opfilter keeps and replays on begin.
    static let maximumCELShadowMismatches = 500

    static func keepingNewest<Item>(_ items: [Item], ordered order: Order, limit: Int) -> [Item] {
        switch order {
        case .newestFirst: return Array(items.prefix(limit))
        case .oldestFirst: return Array(items.suffix(limit))
        }
    }
}
