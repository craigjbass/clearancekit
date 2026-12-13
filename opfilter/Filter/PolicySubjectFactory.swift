//
//  PolicySubjectFactory.swift
//  opfilter
//

struct PolicySubjectFactory {
    let processTree: ProcessTreeProtocol

    static func processFacts(of event: FileAuthEvent) -> ProcessFacts {
        ProcessFacts(processPath: event.processPath, teamID: event.teamID, signingID: event.signingID)
    }

    // Each closure captures one object, so the subject does not copy the event.
    func policySubject(for event: FileAuthEvent) -> PolicySubject {
        let lookup = ProcessTreeSubjectLookup(
            processTree: processTree,
            processIdentity: event.processIdentity,
            responsibleIdentity: event.responsibleIdentity
        )
        return PolicySubject(
            process: Self.processFacts(of: event),
            ancestors: { lookup.processAncestors() },
            responsibleProcess: { lookup.responsibleProcess() },
            responsibleAncestors: { lookup.responsibleAncestors() }
        )
    }
}

// The responsible process and its ancestors share one record lookup. The
// subject calls each method at most one time, and holds its own lock while
// it does, so `responsibleProcess()` and `responsibleAncestors()` do not run
// at the same time.
private final class ProcessTreeSubjectLookup: @unchecked Sendable {
    private enum RecordLookup {
        case notLoaded
        case loaded(ProcessRecord?)
    }

    private let processTree: ProcessTreeProtocol
    private let processIdentity: ProcessIdentity
    private let responsibleIdentity: ProcessIdentity
    private var record = RecordLookup.notLoaded

    init(processTree: ProcessTreeProtocol, processIdentity: ProcessIdentity, responsibleIdentity: ProcessIdentity) {
        self.processTree = processTree
        self.processIdentity = processIdentity
        self.responsibleIdentity = responsibleIdentity
    }

    func processAncestors() -> [AncestorInfo] {
        processTree.ancestors(of: processIdentity)
    }

    func responsibleProcess() -> ResponsibleProcess {
        guard let responsibleRecord = responsibleRecord() else { return .unknown }
        return .known(ProcessFacts(
            processPath: responsibleRecord.path,
            teamID: responsibleRecord.teamID,
            signingID: responsibleRecord.signingID
        ))
    }

    func responsibleAncestors() -> [AncestorInfo] {
        guard let responsibleRecord = responsibleRecord() else { return [] }
        return processTree.ancestors(of: responsibleRecord.identity)
    }

    private func responsibleRecord() -> ProcessRecord? {
        if case .loaded(let loaded) = record { return loaded }
        let loaded = lookUpResponsibleRecord()
        record = .loaded(loaded)
        return loaded
    }

    private func lookUpResponsibleRecord() -> ProcessRecord? {
        guard responsibleIdentity != processIdentity else { return nil }
        guard let record = processTree.record(of: responsibleIdentity) else { return nil }
        guard record.identity != processIdentity else { return nil }
        return record
    }
}
