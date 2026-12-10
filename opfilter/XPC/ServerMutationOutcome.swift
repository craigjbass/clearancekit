//
//  ServerMutationOutcome.swift
//  opfilter
//

enum ServerMutationOutcome: Equatable {
    case applied
    case notConfigured
    case duplicateID
}

extension ServerMutationOutcome {
    var xpcReply: Bool {
        self == .applied
    }
}
