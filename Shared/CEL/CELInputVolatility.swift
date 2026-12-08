enum CELInputVolatility: Equatable, Sendable {
    case stableOnly
    case readsVolatileInput

    func combined(with other: CELInputVolatility) -> CELInputVolatility {
        switch (self, other) {
        case (.stableOnly, .stableOnly): return .stableOnly
        default: return .readsVolatileInput
        }
    }
}
