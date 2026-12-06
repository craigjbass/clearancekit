indirect enum CELType: Equatable, Sendable {
    case bool
    case int
    case string
    case null
    case decision
    case accessKind
    case process
    case ancestor
    case list(CELType)
    case nullable(CELType)
}
