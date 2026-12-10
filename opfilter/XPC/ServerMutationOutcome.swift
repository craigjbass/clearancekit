//
//  ServerMutationOutcome.swift
//  opfilter
//

enum ServerMutationOutcome: Equatable {
    case applied
    case notConfigured
    case duplicateID
    case refusedByManagedSetting
}

extension ServerMutationOutcome {
    var xpcReply: Bool {
        self == .applied
    }
}
