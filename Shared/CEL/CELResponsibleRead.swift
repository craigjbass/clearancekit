import Foundation

/// Process field values that select a process. FAARuleTranslator writes the
/// responsible process checks as `in` tests on these fields, so the cache gate
/// checks every such rule with four set lookups.
struct CELProcessSelection: Sendable {
    let paths: Set<String>
    let teamIDs: Set<String>
    let signingIDs: Set<String>
    let signatures: Set<String>

    static let empty = CELProcessSelection(paths: [], teamIDs: [], signingIDs: [], signatures: [])

    func union(_ other: CELProcessSelection) -> CELProcessSelection {
        CELProcessSelection(
            paths: paths.union(other.paths),
            teamIDs: teamIDs.union(other.teamIDs),
            signingIDs: signingIDs.union(other.signingIDs),
            signatures: signatures.union(other.signatures)
        )
    }

    func matches(_ process: CELProcessFacts) -> Bool {
        if paths.contains(process.path) { return true }
        if teamIDs.contains(process.teamID) { return true }
        if signingIDs.contains(process.signingID) { return true }
        guard !signatures.isEmpty else { return false }
        return signatures.contains("\(process.teamID):\(process.signingID)")
    }

    func adding(_ values: Set<String>, of field: CELProcessField) -> CELProcessSelection? {
        switch field {
        case .path: return CELProcessSelection(paths: paths.union(values), teamIDs: teamIDs, signingIDs: signingIDs, signatures: signatures)
        case .teamID: return CELProcessSelection(paths: paths, teamIDs: teamIDs.union(values), signingIDs: signingIDs, signatures: signatures)
        case .signingID: return CELProcessSelection(paths: paths, teamIDs: teamIDs, signingIDs: signingIDs.union(values), signatures: signatures)
        case .signature: return CELProcessSelection(paths: paths, teamIDs: teamIDs, signingIDs: signingIDs, signatures: signatures.union(values))
        case .ancestors: return nil
        }
    }
}

/// The processes for which a rule can read `responsible`: the processes in
/// the selection, and the processes that make a condition true. A condition
/// is a bool program over the scalar fields of `process`.
struct CELProcessMatch: Sendable {
    let selection: CELProcessSelection
    let conditions: [any CELCompiledExpression]

    func merged(with other: CELProcessMatch) -> CELProcessMatch {
        CELProcessMatch(selection: selection.union(other.selection), conditions: conditions + other.conditions)
    }

    func matches(_ process: CELProcessFacts) -> Bool {
        if selection.matches(process) { return true }
        guard !conditions.isEmpty else { return false }
        let context = CELProcessMatchContext.make(for: process)
        return conditions.contains { conditionMatches($0, in: context) }
    }

    // An evaluation error counts as a match, so a condition that fails gives
    // the stricter answer: the rule can read responsible for the process.
    private func conditionMatches(_ condition: any CELCompiledExpression, in context: CELEvaluationContext) -> Bool {
        switch condition.evaluate(context) {
        case .success(.bool(let matches)): return matches
        case .success, .failure: return true
        }
    }
}

/// Says for which processes a program or rule can read `responsible`.
enum CELResponsibleRead: Sendable {
    case never
    case whenProcessMatches(CELProcessMatch)
    case forEveryProcess

    func combined(with other: CELResponsibleRead) -> CELResponsibleRead {
        switch (self, other) {
        case (.forEveryProcess, _), (_, .forEveryProcess):
            return .forEveryProcess
        case (.never, _):
            return other
        case (_, .never):
            return self
        case (.whenProcessMatches(let match), .whenProcessMatches(let otherMatch)):
            return .whenProcessMatches(match.merged(with: otherMatch))
        }
    }

    func readsResponsible(for process: CELProcessFacts) -> Bool {
        switch self {
        case .never: return false
        case .forEveryProcess: return true
        case .whenProcessMatches(let match): return match.matches(process)
        }
    }
}

extension CELResponsibleRead {
    // The top-level shape `c ? a : b` reads responsible only where `c` is true
    // when `c` reads scalar process fields only and `b` does not read
    // responsible. FAARuleTranslator writes this shape for the responsible
    // process checks. Every other shape that reads responsible reads it for
    // every process.
    init(_ expression: CELTypedExpression) {
        guard expression.root.readsResponsible else {
            self = .never
            return
        }
        guard case .conditional(let condition, _, let whenFalse) = expression.root,
              condition.readsScalarProcessFieldsOnly,
              !whenFalse.readsResponsible
        else {
            self = .forEveryProcess
            return
        }
        if let selection = condition.processSelection(in: expression.constants) {
            self = .whenProcessMatches(CELProcessMatch(selection: selection, conditions: []))
            return
        }
        let conditionExpression = CELTypedExpression(root: condition, type: .bool, constants: expression.constants, loopSlotCount: 0)
        self = .whenProcessMatches(CELProcessMatch(selection: .empty, conditions: [CELTreeInterpreter(conditionExpression)]))
    }
}

private enum CELProcessMatchContext {
    private static let unusedPath = ""
    private static let unusedOperation = ""

    // A condition reads scalar process fields only, so the other inputs are
    // never read.
    static func make(for process: CELProcessFacts) -> CELEvaluationContext {
        CELEvaluationContext(
            path: unusedPath,
            access: .read,
            operation: unusedOperation,
            process: process,
            processAncestors: { [] },
            responsible: { nil },
            responsibleAncestors: { [] }
        )
    }
}

private extension CELIR {
    var readsResponsible: Bool {
        var pending = [self]
        while let node = pending.popLast() {
            if case .loadVariable(.responsible) = node { return true }
            pending.append(contentsOf: node.children)
        }
        return false
    }

    var readsScalarProcessFieldsOnly: Bool {
        var pending = [self]
        while let node = pending.popLast() {
            guard node.isScalarProcessNode else { return false }
            pending.append(contentsOf: node.children)
        }
        return true
    }

    private var isScalarProcessNode: Bool {
        switch self {
        case .loadVariable(let variable):
            return variable == .process
        case .loadField(_, let field):
            return field != .ancestors
        case .loadAncestors, .loadLoopVariable, .exists, .all:
            return false
        case .constant, .not, .and, .or, .conditional, .compare, .inStringSet, .inList, .stringFunction, .isNull:
            return true
        }
    }

    // Reads an `||` chain of `process.<field> in [literals]` tests. Any other
    // node gives nil, and the condition runs as a program.
    func processSelection(in constants: CELConstantPool) -> CELProcessSelection? {
        var selection = CELProcessSelection.empty
        var pending = [self]
        while let node = pending.popLast() {
            switch node {
            case .or(let left, let right):
                pending.append(contentsOf: [left, right])
            case .inStringSet(.loadField(.loadVariable(.process), let field), let setIndex):
                guard constants.stringSets.indices.contains(setIndex),
                      let added = selection.adding(constants.stringSets[setIndex], of: field)
                else { return nil }
                selection = added
            default:
                return nil
            }
        }
        return selection
    }
}
