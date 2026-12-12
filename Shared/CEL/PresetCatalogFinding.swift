import Foundation

struct PresetCatalogFinding: Equatable, Sendable {
    let path: String
    let line: Int
    let ruleID: UUID?
    let text: String

    var formatted: String {
        guard let ruleID else { return "\(path):\(line): error: \(text)" }
        return "\(path):\(line): error: rule \(ruleID.uuidString): \(text)"
    }
}
