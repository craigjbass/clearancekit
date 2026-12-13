struct CELProcessFacts: Equatable, Sendable {
    let path: String
    let teamID: String
    let signingID: String
}

private enum CELReadCache<Value> {
    case notRead
    case read(Value)
}

private enum CELContextFailure {
    static let responsibleIsNull = "responsible process is null"
}

final class CELEvaluationContext {
    let path: String
    let access: CELAccessKind
    let operation: String
    private let process: CELProcessFacts
    private let responsible: () -> CELProcessFacts?
    private let processAncestors: () -> [CELProcessFacts]
    private let responsibleAncestors: () -> [CELProcessFacts]
    private var responsibleCache = CELReadCache<CELProcessFacts?>.notRead
    private var processAncestryCache = CELReadCache<[CELProcessFacts]>.notRead
    private var responsibleAncestryCache = CELReadCache<[CELProcessFacts]>.notRead
    private(set) var checkedProcess = CELCheckedProcess.itself
    private(set) var inputVolatility = CELInputVolatility.stableOnly

    init(
        path: String,
        access: CELAccessKind,
        operation: String,
        process: CELProcessFacts,
        processAncestors: @escaping () -> [CELProcessFacts],
        responsible: @escaping () -> CELProcessFacts?,
        responsibleAncestors: @escaping () -> [CELProcessFacts]
    ) {
        self.path = path
        self.access = access
        self.operation = operation
        self.process = process
        self.processAncestors = processAncestors
        self.responsible = responsible
        self.responsibleAncestors = responsibleAncestors
    }

    func startRuleEvaluation() {
        checkedProcess = .itself
    }

    // Every evaluated load of `responsible` records the process that the rule
    // checked, so a decision can name it in the audit log and in Touch ID.
    func loadResponsible() -> CELValue {
        inputVolatility = inputVolatility.combined(with: .readsVolatileInput)
        guard let responsible = readResponsible() else {
            checkedProcess = .unknownResponsible
            return .null
        }
        checkedProcess = .responsible(responsible)
        return .process(.responsible)
    }

    func recordAncestorsLoad() {
        inputVolatility = inputVolatility.combined(with: .readsVolatileInput)
    }

    func facts(of reference: CELProcessReference) -> Result<CELProcessFacts, CELError> {
        switch reference {
        case .process:
            return .success(process)
        case .responsible:
            guard let responsible = readResponsible() else {
                return .failure(.evaluationFailed(CELContextFailure.responsibleIsNull))
            }
            return .success(responsible)
        }
    }

    func ancestry(of reference: CELProcessReference) -> Result<[CELProcessFacts], CELError> {
        switch reference {
        case .process:
            return .success(readProcessAncestry())
        case .responsible:
            guard readResponsible() != nil else {
                return .failure(.evaluationFailed(CELContextFailure.responsibleIsNull))
            }
            return .success(readResponsibleAncestry())
        }
    }

    private func readResponsible() -> CELProcessFacts? {
        if case .read(let facts) = responsibleCache {
            return facts
        }
        let facts = responsible()
        responsibleCache = .read(facts)
        return facts
    }

    private func readProcessAncestry() -> [CELProcessFacts] {
        if case .read(let ancestry) = processAncestryCache {
            return ancestry
        }
        let ancestry = processAncestors()
        processAncestryCache = .read(ancestry)
        return ancestry
    }

    private func readResponsibleAncestry() -> [CELProcessFacts] {
        if case .read(let ancestry) = responsibleAncestryCache {
            return ancestry
        }
        let ancestry = responsibleAncestors()
        responsibleAncestryCache = .read(ancestry)
        return ancestry
    }
}
