enum CELDecision: Equatable, Sendable {
    case allow
    case deny
    case requireAuthorization
}

enum CELAccessKind: Equatable, Sendable {
    case read
    case write
}

enum CELProcessReference: Equatable, Sendable {
    case process
    case responsible
}

enum CELValue: Equatable, Sendable {
    case bool(Bool)
    case int(Int64)
    case string(String)
    case null
    case decision(CELDecision)
    case accessKind(CELAccessKind)
    case process(CELProcessReference)
    case ancestor(index: Int, owner: CELProcessReference)
    case ancestorList(CELProcessReference)
    case list([CELValue])
}
