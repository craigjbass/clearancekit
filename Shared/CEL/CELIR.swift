enum CELComparison: Equatable, Sendable {
    case equal
    case notEqual
    case less
    case lessOrEqual
    case greater
    case greaterOrEqual
}

enum CELStringFunction: Equatable, Sendable {
    case startsWith
    case endsWith
    case contains
    case size
}

struct CELConstantPool: Sendable {
    var values: [CELValue]
    var stringSets: [Set<String>]
}

indirect enum CELIR: Sendable {
    case constant(index: Int)
    case loadVariable(CELVariable)
    case loadField(CELIR, CELProcessField)
    case loadAncestors(CELIR)
    case loadLoopVariable(slot: Int)
    case not(CELIR)
    case and(CELIR, CELIR)
    case or(CELIR, CELIR)
    case conditional(CELIR, CELIR, CELIR)
    case compare(CELComparison, CELIR, CELIR)
    case inStringSet(CELIR, setIndex: Int)
    case inList(CELIR, CELIR)
    case stringFunction(CELStringFunction, CELIR, CELIR?)
    case exists(list: CELIR, slot: Int, body: CELIR)
    case all(list: CELIR, slot: Int, body: CELIR)
    case isNull(CELIR)
}

struct CELTypedExpression: Sendable {
    let root: CELIR
    let type: CELType
    let constants: CELConstantPool
    let loopSlotCount: Int
}

extension CELIR {
    var children: [CELIR] {
        switch self {
        case .constant, .loadVariable, .loadLoopVariable:
            return []
        case .loadField(let operand, _),
             .loadAncestors(let operand),
             .not(let operand),
             .isNull(let operand),
             .inStringSet(let operand, _):
            return [operand]
        case .and(let left, let right),
             .or(let left, let right),
             .compare(_, let left, let right),
             .inList(let left, let right):
            return [left, right]
        case .conditional(let condition, let whenTrue, let whenFalse):
            return [condition, whenTrue, whenFalse]
        case .stringFunction(_, let operand, let argument):
            return argument.map { [operand, $0] } ?? [operand]
        case .exists(let list, _, let body), .all(let list, _, let body):
            return [list, body]
        }
    }
}
