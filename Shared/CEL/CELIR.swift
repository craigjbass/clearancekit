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
