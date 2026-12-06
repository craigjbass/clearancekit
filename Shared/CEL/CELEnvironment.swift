enum CELVariable: Int, CaseIterable, Sendable {
    case path
    case access
    case operation
    case process
    case responsible
}

enum CELProcessField: Int, Sendable {
    case path
    case teamID
    case signingID
    case signature
    case ancestors
}

struct CELVariableDeclaration: Sendable {
    let variable: CELVariable
    let type: CELType
}

struct CELConstantDeclaration: Sendable {
    let value: CELValue
    let type: CELType
}

struct CELEnvironment: Sendable {
    let variables: [String: CELVariableDeclaration]
    let constants: [String: CELConstantDeclaration]
    let processFields: [String: CELProcessField]

    static let faaRule = CELEnvironment(
        variables: [
            "path": CELVariableDeclaration(variable: .path, type: .string),
            "access": CELVariableDeclaration(variable: .access, type: .accessKind),
            "operation": CELVariableDeclaration(variable: .operation, type: .string),
            "process": CELVariableDeclaration(variable: .process, type: .process),
            "responsible": CELVariableDeclaration(variable: .responsible, type: .nullable(.process))
        ],
        constants: [
            "READ": CELConstantDeclaration(value: .accessKind(.read), type: .accessKind),
            "WRITE": CELConstantDeclaration(value: .accessKind(.write), type: .accessKind),
            "ALLOW": CELConstantDeclaration(value: .decision(.allow), type: .decision),
            "DENY": CELConstantDeclaration(value: .decision(.deny), type: .decision),
            "REQUIRE_AUTHORIZATION": CELConstantDeclaration(value: .decision(.requireAuthorization), type: .decision)
        ],
        processFields: [
            "path": .path,
            "team_id": .teamID,
            "signing_id": .signingID,
            "signature": .signature,
            "ancestors": .ancestors
        ]
    )

    func isDeclared(_ name: String) -> Bool {
        variables[name] != nil || constants[name] != nil
    }
}
