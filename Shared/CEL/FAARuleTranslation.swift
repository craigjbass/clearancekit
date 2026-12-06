import Foundation

struct FAARuleTranslation: Equatable, Sendable {
    let ruleID: UUID
    let appliesCondition: String?
    let evaluation: String
}
