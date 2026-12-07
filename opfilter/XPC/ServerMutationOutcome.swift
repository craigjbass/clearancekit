//
//  ServerMutationOutcome.swift
//  opfilter
//

enum ServerMutationOutcome: Equatable {
    case applied
    case notConfigured
    case duplicateID
    case jailFlagWriteFailed
    case compileFailed
    case refusedByManagedSetting
}

extension ServerMutationOutcome {
    /// An update of an unknown rule ID replies true, the same as before the
    /// compile gate.
    init(ruleSave: RuleSaveResult) {
        switch ruleSave {
        case .saved, .ruleNotFound: self = .applied
        case .duplicateID: self = .duplicateID
        case .compileFailed: self = .compileFailed
        }
    }

    var xpcReply: Bool {
        self == .applied
    }
}
