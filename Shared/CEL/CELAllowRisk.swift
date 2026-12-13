import Foundation

// A definition that does not compile is enforced by opfilter as deny-all,
// which allows no identity.
func allowRisk(for definition: CELRuleDefinition) -> AllowRisk {
    switch CELRuleDefinitionCompiler.compile(definition, source: .user) {
    case .success(let rule): return allowRisk(for: rule)
    case .failure: return .noKnownRisk
    }
}

// The broad responsible check runs each allowed identity against each other
// one, so the probe count grows with the square of the identity count. Past
// this bound a save-time check could run for minutes.
private let maximumProbeIdentities = 64

func allowRisk(for rule: CELRule) -> AllowRisk {
    let prober = CELAllowRiskProber(rule: rule)
    guard prober.identityCount <= maximumProbeIdentities else { return .tooManyIdentitiesToCheck }
    let probesInRiskOrder: [(risk: AllowRisk, isAllowed: () -> Bool)] = [
        (.spotlightIndexer, prober.allowsSpotlightIndexer),
        (.webKitService, prober.allowsUncheckedWebKitService),
        (.responsibleProcessAllow, prober.allowsWebKitServiceThroughAllowedResponsible),
        (.broadResponsibleProcessCheck, prober.allowsThroughBroadResponsibleCheck),
        (.signingIDFromAnyTeam, prober.allowsSigningIDFromAnyTeam),
    ]
    return probesInRiskOrder.first { $0.isAllowed() }?.risk ?? .noKnownRisk
}

private enum CELAllowRiskProbeFacts {
    static let child = CELProcessFacts(
        path: "/usr/local/bin/clearancekit-probe-child",
        teamID: "PROBETEAM0",
        signingID: "uk.craigbass.clearancekit.probe.child"
    )
    static let unrelatedResponsible = CELProcessFacts(
        path: "/Applications/ProbeUnrelated.app/Contents/MacOS/ProbeUnrelated",
        teamID: "PROBETEAM1",
        signingID: "uk.craigbass.clearancekit.probe.unrelated"
    )
    static let unsignedUnknown = CELProcessFacts(path: "/tmp/clearancekit-probe-unsigned", teamID: "", signingID: "")
    static let identityPath = "/usr/local/bin/clearancekit-probe-identity"
    static let anyTeamSigningID = "uk.craigbass.clearancekit.probe.any"
    static let anySigningIDTeam = "PROBETEAM2"
    static let operation = "open"
    static let accessKinds: [CELAccessKind] = [.read, .write]
}

private enum CELProbePathText {
    static let separator: Character = "/"
    static let doubleStar = "**"
    static let star = "*"
    static let questionMark = "?"
    static let componentName = "probe"
    static let characterName = "p"
    static let signatureSeparator: Character = ":"
}

private enum CELProbeResponsible {
    case itself
    case other(CELProcessFacts)
}

// Each identity runs as the process itself, and as the only ancestor of the probe child.
private enum CELProbeShape: CaseIterable {
    case identityAsProcess
    case identityAsAncestorOfChild
}

private struct CELAllowRiskProbe {
    let process: CELProcessFacts
    let processAncestors: [CELProcessFacts]
    let responsible: CELProcessFacts
    let responsibleAncestors: [CELProcessFacts]
}

private struct CELAllowRiskProber {
    private let rule: CELRule
    private let probePath: String
    private let constants: [String]
    private let allowedIdentities: [CELProcessFacts]

    init(rule: CELRule) {
        self.rule = rule
        self.probePath = Self.probePath(for: rule.appliesPath)
        let appliesConstants = rule.appliesCondition?.stringConstants ?? []
        let constants = rule.evaluation.stringConstants.union(appliesConstants).filter { !$0.isEmpty }.sorted()
        self.constants = constants
        self.allowedIdentities = constants.flatMap(Self.allowedIdentities(of:))
    }

    var identityCount: Int {
        allowedIdentities.count
    }

    func allowsSpotlightIndexer() -> Bool {
        let signingIDIdentities = spotlightIndexerSigningIDs.map {
            CELProcessFacts(path: CELAllowRiskProbeFacts.identityPath, teamID: appleTeamID, signingID: $0)
        }
        let pathIdentities = pathConstants(lastComponentIn: spotlightIndexerBinaryNames).map {
            CELProcessFacts(path: $0, teamID: appleTeamID, signingID: spotlightIndexerSigningID(forBinaryName: Self.lastComponent(of: $0)))
        }
        return (signingIDIdentities + pathIdentities).contains { allowsIdentity($0, responsible: .itself) }
    }

    func allowsUncheckedWebKitService() -> Bool {
        let webKitSigningIDs = Set(defaultResponsibleProcessChecks.map(\.signingID))
        let pathIdentities = pathConstants(lastComponentIn: webKitSigningIDs).map {
            CELProcessFacts(path: $0, teamID: appleTeamID, signingID: Self.lastComponent(of: $0))
        }
        let unrelated = CELProbeResponsible.other(CELAllowRiskProbeFacts.unrelatedResponsible)
        return (Self.webKitServices + pathIdentities).contains { allowsIdentity($0, responsible: unrelated) }
    }

    func allowsWebKitServiceThroughAllowedResponsible() -> Bool {
        Self.webKitServices.contains { webKitService in
            allowedIdentities.contains { allowsIdentity(webKitService, responsible: .other($0)) }
        }
    }

    func allowsThroughBroadResponsibleCheck() -> Bool {
        let processes = [CELAllowRiskProbeFacts.unsignedUnknown] + allowedIdentities.filter { !Self.isWebKitService($0) }
        let unrelated = CELProbeResponsible.other(CELAllowRiskProbeFacts.unrelatedResponsible)
        return processes.contains { process in
            CELProbeShape.allCases.contains { shape in
                CELAllowRiskProbeFacts.accessKinds.contains { access in
                    guard !allows(Self.probe(shape, identity: process, responsible: unrelated), access: access) else { return false }
                    return allowedIdentities.contains { allows(Self.probe(shape, identity: process, responsible: .other($0)), access: access) }
                }
            }
        }
    }

    func allowsSigningIDFromAnyTeam() -> Bool {
        signingIDConstants.contains { signingID in
            let identity = CELProcessFacts(path: CELAllowRiskProbeFacts.identityPath, teamID: "", signingID: signingID)
            return allowsIdentity(identity, responsible: .itself)
        }
    }

    private var signingIDConstants: [String] {
        constants.flatMap { constant -> [String] in
            guard !constant.hasPrefix(String(CELProbePathText.separator)) else { return [] }
            guard let pair = Self.teamAndSigningID(of: constant) else { return [constant] }
            return pair.signingID.isEmpty ? [] : [pair.signingID]
        }
    }

    private func pathConstants(lastComponentIn names: Set<String>) -> [String] {
        constants.filter { $0.hasPrefix(String(CELProbePathText.separator)) && names.contains(Self.lastComponent(of: $0)) }
    }

    private func allowsIdentity(_ identity: CELProcessFacts, responsible: CELProbeResponsible) -> Bool {
        CELProbeShape.allCases.contains { shape in
            CELAllowRiskProbeFacts.accessKinds.contains { allows(Self.probe(shape, identity: identity, responsible: responsible), access: $0) }
        }
    }

    private func allows(_ probe: CELAllowRiskProbe, access: CELAccessKind) -> Bool {
        let context = context(for: probe, access: access)
        guard appliesConditionHolds(in: context) else { return false }
        switch rule.evaluation.expression.evaluate(context) {
        case .success(.decision(.allow)), .success(.decision(.requireAuthorization)):
            return true
        case .success, .failure:
            return false
        }
    }

    private func appliesConditionHolds(in context: CELEvaluationContext) -> Bool {
        guard let appliesCondition = rule.appliesCondition else { return true }
        guard case .success(.bool(true)) = appliesCondition.expression.evaluate(context) else { return false }
        return true
    }

    private func context(for probe: CELAllowRiskProbe, access: CELAccessKind) -> CELEvaluationContext {
        CELEvaluationContext(
            path: probePath,
            access: access,
            operation: CELAllowRiskProbeFacts.operation,
            process: probe.process,
            processAncestors: { probe.processAncestors },
            responsible: { probe.responsible },
            responsibleAncestors: { probe.responsibleAncestors }
        )
    }

    private static func probe(_ shape: CELProbeShape, identity: CELProcessFacts, responsible: CELProbeResponsible) -> CELAllowRiskProbe {
        switch shape {
        case .identityAsProcess:
            return probe(process: identity, ancestors: [], responsible: responsible)
        case .identityAsAncestorOfChild:
            return probe(process: CELAllowRiskProbeFacts.child, ancestors: [identity], responsible: responsible)
        }
    }

    // A process with no named responsible process is its own responsible process.
    private static func probe(process: CELProcessFacts, ancestors: [CELProcessFacts], responsible: CELProbeResponsible) -> CELAllowRiskProbe {
        switch responsible {
        case .itself:
            return CELAllowRiskProbe(process: process, processAncestors: ancestors, responsible: process, responsibleAncestors: ancestors)
        case .other(let other):
            return CELAllowRiskProbe(process: process, processAncestors: ancestors, responsible: other, responsibleAncestors: [])
        }
    }

    private static let webKitServices: [CELProcessFacts] = defaultResponsibleProcessChecks.map {
        CELProcessFacts(path: CELAllowRiskProbeFacts.identityPath, teamID: $0.teamID, signingID: $0.signingID)
    }

    private static func isWebKitService(_ identity: CELProcessFacts) -> Bool {
        webKitServices.contains { $0.teamID == identity.teamID && $0.signingID == identity.signingID }
    }

    private static func allowedIdentities(of constant: String) -> [CELProcessFacts] {
        if constant.hasPrefix(String(CELProbePathText.separator)) {
            return [CELProcessFacts(path: constant, teamID: "", signingID: "")]
        }
        if let pair = teamAndSigningID(of: constant) {
            return [CELProcessFacts(path: CELAllowRiskProbeFacts.identityPath, teamID: pair.teamID, signingID: pair.signingID)]
        }
        return [
            CELProcessFacts(path: CELAllowRiskProbeFacts.identityPath, teamID: constant, signingID: CELAllowRiskProbeFacts.anyTeamSigningID),
            CELProcessFacts(path: CELAllowRiskProbeFacts.identityPath, teamID: CELAllowRiskProbeFacts.anySigningIDTeam, signingID: constant),
        ]
    }

    private static func teamAndSigningID(of constant: String) -> (teamID: String, signingID: String)? {
        let parts = constant.split(separator: CELProbePathText.signatureSeparator, omittingEmptySubsequences: false)
        guard parts.count == 2 else { return nil }
        return (String(parts[0]), String(parts[1]))
    }

    private static func lastComponent(of path: String) -> String {
        path.split(separator: CELProbePathText.separator).last.map(String.init) ?? ""
    }

    private static func probePath(for appliesPath: String) -> String {
        appliesPath
            .split(separator: CELProbePathText.separator, omittingEmptySubsequences: false)
            .map(probeComponent(for:))
            .joined(separator: String(CELProbePathText.separator))
    }

    private static func probeComponent(for component: Substring) -> String {
        guard component != CELProbePathText.doubleStar else { return CELProbePathText.componentName }
        return component
            .replacingOccurrences(of: CELProbePathText.star, with: CELProbePathText.componentName)
            .replacingOccurrences(of: CELProbePathText.questionMark, with: CELProbePathText.characterName)
    }
}
