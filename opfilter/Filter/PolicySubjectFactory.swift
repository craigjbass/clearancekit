//
//  PolicySubjectFactory.swift
//  opfilter
//

struct PolicySubjectFactory {
    let processTree: ProcessTreeProtocol

    static func processFacts(of event: FileAuthEvent) -> ProcessFacts {
        ProcessFacts(processPath: event.processPath, teamID: event.teamID, signingID: event.signingID)
    }

    private func responsibleRecord(of event: FileAuthEvent) -> ProcessRecord? {
        guard event.responsibleIdentity != event.processIdentity else { return nil }
        guard let record = processTree.record(of: event.responsibleIdentity) else { return nil }
        guard record.identity != event.processIdentity else { return nil }
        return record
    }

    // The responsible process and its ancestors share one record lookup.
    func policySubject(for event: FileAuthEvent) -> PolicySubject {
        let responsibleRecord = MemoizedLookup { self.responsibleRecord(of: event) }
        return PolicySubject(
            process: Self.processFacts(of: event),
            ancestors: { self.processTree.ancestors(of: event.processIdentity) },
            responsibleProcess: { Self.responsibleProcess(from: responsibleRecord.value()) },
            responsibleAncestors: { self.responsibleAncestors(of: responsibleRecord.value()) }
        )
    }

    private func responsibleAncestors(of responsibleRecord: ProcessRecord?) -> [AncestorInfo] {
        guard let responsibleRecord else { return [] }
        return processTree.ancestors(of: responsibleRecord.identity)
    }

    private static func responsibleProcess(from responsibleRecord: ProcessRecord?) -> ResponsibleProcess {
        guard let responsibleRecord else { return .unknown }
        return .known(ProcessFacts(
            processPath: responsibleRecord.path,
            teamID: responsibleRecord.teamID,
            signingID: responsibleRecord.signingID
        ))
    }
}
