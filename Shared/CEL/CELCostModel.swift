struct CELCost: Equatable, Sendable {
    let fixed: Int
    let perAncestor: Int

    static let zero = CELCost(fixed: 0, perAncestor: 0)

    func adding(_ other: CELCost) -> CELCost {
        CELCost(fixed: Self.saturatingSum(fixed, other.fixed), perAncestor: Self.saturatingSum(perAncestor, other.perAncestor))
    }

    func higher(than other: CELCost) -> CELCost {
        CELCost(fixed: max(fixed, other.fixed), perAncestor: max(perAncestor, other.perAncestor))
    }

    func repeated(_ count: Int) -> CELCost {
        CELCost(fixed: Self.saturatingProduct(fixed, count), perAncestor: Self.saturatingProduct(perAncestor, count))
    }

    func exceeds(_ limit: CELCostLimit) -> Bool {
        fixed > limit.fixed || perAncestor > limit.perAncestor
    }

    private static func saturatingSum(_ left: Int, _ right: Int) -> Int {
        let (sum, overflow) = left.addingReportingOverflow(right)
        return overflow ? Int.max : sum
    }

    private static func saturatingProduct(_ left: Int, _ right: Int) -> Int {
        let (product, overflow) = left.multipliedReportingOverflow(by: right)
        return overflow ? Int.max : product
    }
}

struct CELCostLimit: Equatable, Sendable {
    let fixed: Int
    let perAncestor: Int

    static let faaRule = CELCostLimit(fixed: 10_000, perAncestor: 1_000)
}

struct CELCostModel {
    // Cost bound only: a loop nested inside an ancestor loop is costed as if the ancestor list
    // held this many entries. Evaluation never truncates the ancestor list.
    static let maximumAncestorDepthForCost = 64

    static func cost(of expression: CELTypedExpression) -> CELCost {
        var walk = CELCostWalk(constants: expression.constants)
        return walk.run(expression.root)
    }
}

private enum CELCostStep {
    case visit(CELIR)
    case combine(CELIR)
}

private enum CELLoopSource {
    case ancestors
    case constantList(count: Int)
}

private struct CELCostWalk {
    private static let singleNode = CELCost(fixed: 1, perAncestor: 0)

    let constants: CELConstantPool
    private var steps: [CELCostStep] = []
    private var costs: [CELCost] = []

    init(constants: CELConstantPool) {
        self.constants = constants
    }

    mutating func run(_ root: CELIR) -> CELCost {
        steps.append(.visit(root))
        while let step = steps.popLast() {
            switch step {
            case .visit(let node):
                steps.append(.combine(node))
                for child in node.children.reversed() {
                    steps.append(.visit(child))
                }
            case .combine(let node):
                combine(node)
            }
        }
        return costs.popLast() ?? .zero
    }

    private mutating func popChildCosts(_ count: Int) -> [CELCost] {
        let childCosts = Array(costs.suffix(count))
        costs.removeLast(childCosts.count)
        return childCosts
    }

    private mutating func combine(_ node: CELIR) {
        let childCosts = popChildCosts(node.children.count)
        costs.append(cost(of: node, childCosts: childCosts))
    }

    private func cost(of node: CELIR, childCosts: [CELCost]) -> CELCost {
        switch node {
        case .conditional:
            let branches = childCosts[1].higher(than: childCosts[2])
            return Self.singleNode.adding(childCosts[0]).adding(branches)
        case .exists(let list, _, _), .all(let list, _, _):
            return loopCost(list: list, listCost: childCosts[0], bodyCost: childCosts[1])
        default:
            return childCosts.reduce(Self.singleNode) { $0.adding($1) }
        }
    }

    private func loopCost(list: CELIR, listCost: CELCost, bodyCost: CELCost) -> CELCost {
        let header = Self.singleNode.adding(listCost)
        switch source(of: list) {
        case .ancestors:
            let depth = CELCostModel.maximumAncestorDepthForCost
            let nestedLoopCost = CELCost(fixed: bodyCost.perAncestor, perAncestor: 0).repeated(depth)
            let nestedCost = nestedLoopCost.adding(CELCost(fixed: bodyCost.fixed, perAncestor: 0)).fixed
            return header.adding(CELCost(fixed: 0, perAncestor: nestedCost))
        case .constantList(let count):
            return header.adding(bodyCost.repeated(count))
        }
    }

    private func source(of list: CELIR) -> CELLoopSource {
        guard case .constant(let index) = list,
              constants.values.indices.contains(index),
              case .list(let items) = constants.values[index] else {
            return .ancestors
        }
        return .constantList(count: items.count)
    }
}
