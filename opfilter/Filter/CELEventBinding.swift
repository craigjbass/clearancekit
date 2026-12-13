//
//  CELEventBinding.swift
//  opfilter
//

enum CELEventBinding {
    static func request(for query: PolicyQuery) -> CELPolicyRequest {
        let subject = query.subject
        return CELPolicyRequest(
            path: query.path,
            secondaryPath: query.secondaryPath,
            reach: query.reach,
            access: celAccessKind(of: query.accessKind),
            operation: query.operation,
            process: celProcessFacts(of: subject.process),
            responsible: { celResponsibleFacts(of: subject.loadResponsibleProcess()) },
            processAncestors: { subject.loadAncestors().map(celProcessFacts) },
            responsibleAncestors: { subject.loadResponsibleAncestors().map(celProcessFacts) }
        )
    }

    private static func celAccessKind(of accessKind: AccessKind) -> CELAccessKind {
        switch accessKind {
        case .read: return .read
        case .write: return .write
        }
    }

    private static func celResponsibleFacts(of responsibleProcess: ResponsibleProcess) -> CELProcessFacts? {
        switch responsibleProcess {
        case .known(let facts): return celProcessFacts(of: facts)
        case .unknown: return nil
        }
    }

    static func celProcessFacts(of facts: ProcessFacts) -> CELProcessFacts {
        CELProcessFacts(path: facts.processPath, teamID: facts.teamID, signingID: facts.signingID)
    }

    private static func celProcessFacts(of ancestor: AncestorInfo) -> CELProcessFacts {
        CELProcessFacts(path: ancestor.path, teamID: ancestor.teamID, signingID: ancestor.signingID)
    }
}
