struct CELAnalysis: Equatable, Sendable {
    let variablesRead: Set<CELVariable>
    let readsProcessAncestors: Bool
    let readsResponsibleAncestors: Bool

    init(_ expression: CELTypedExpression) {
        var variablesRead: Set<CELVariable> = []
        var readsProcessAncestors = false
        var readsResponsibleAncestors = false
        var pending = [expression.root]
        while let node = pending.popLast() {
            switch node {
            case .loadVariable(let variable):
                variablesRead.insert(variable)
            case .loadAncestors(.loadVariable(.process)):
                readsProcessAncestors = true
            case .loadAncestors(.loadVariable(.responsible)):
                readsResponsibleAncestors = true
            default:
                break
            }
            pending.append(contentsOf: node.children)
        }
        self.variablesRead = variablesRead
        self.readsProcessAncestors = readsProcessAncestors
        self.readsResponsibleAncestors = readsResponsibleAncestors
    }
}
