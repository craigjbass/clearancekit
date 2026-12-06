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

extension CELType: CustomStringConvertible {
    var description: String {
        switch self {
        case .bool: return "bool"
        case .int: return "int"
        case .string: return "string"
        case .null: return "null"
        case .decision: return "decision"
        case .accessKind: return "accessKind"
        case .process: return "process"
        case .ancestor: return "ancestor"
        case .list(let element): return "list(\(element))"
        case .nullable(let wrapped): return "nullable(\(wrapped))"
        }
    }
}
