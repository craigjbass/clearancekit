//
//  PolicySubjectFactory.swift
//  opfilter
//

struct PolicySubjectFactory {
    let processTree: ProcessTreeProtocol

    static func processFacts(of event: FileAuthEvent) -> ProcessFacts {
        ProcessFacts(processPath: event.processPath, teamID: event.teamID, signingID: event.signingID)
    }

    func responsibleRecord(of event: FileAuthEvent) -> ProcessRecord? {
        guard event.responsibleIdentity != event.processIdentity else { return nil }
        guard let record = processTree.record(of: event.responsibleIdentity) else { return nil }
        guard record.identity != event.processIdentity else { return nil }
        return record
    }

    func responsibleAncestors(of responsibleRecord: ProcessRecord?) -> [AncestorInfo] {
        guard let responsibleRecord else { return [] }
        return processTree.ancestors(of: responsibleRecord.identity)
    }

    func policySubject(
        for event: FileAuthEvent,
        ancestors: [AncestorInfo],
        responsibleRecord: ProcessRecord?,
        responsibleAncestors: [AncestorInfo]
    ) -> PolicySubject {
        PolicySubject(
            process: Self.processFacts(of: event),
            ancestors: ancestors,
            responsibleProcess: Self.responsibleProcess(from: responsibleRecord),
            responsibleAncestors: responsibleAncestors
        )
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
