import Foundation

enum FAARuleTranslator {
    static func translate(_ rule: FAARule) -> FAARuleTranslation {
        FAARuleTranslation(
            ruleID: rule.id,
            appliesCondition: appliesCondition(of: rule),
            evaluation: evaluation(of: rule)
        )
    }

    static func definition(for rule: FAARule) -> CELRuleDefinition {
        let translation = translate(rule)
        return CELRuleDefinition(
            id: rule.id,
            title: rule.protectedPathPrefix,
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: rule.protectedPathPrefix,
            appliesCondition: translation.appliesCondition,
            evaluation: translation.evaluation,
            authorizationSessionDuration: rule.authorizationSessionDuration,
            doubleStarParentMatching: rule.doubleStarParentMatching,
            tests: []
        )
    }

    static func compile(_ rule: FAARule) -> Result<CELRule, CELError> {
        let translation = translate(rule)
        return compileAppliesCondition(translation.appliesCondition).flatMap { appliesCondition in
            CELCompiler.compile(translation.evaluation, expecting: .decision).map { evaluation in
                CELRule(
                    id: rule.id,
                    source: rule.source,
                    title: rule.protectedPathPrefix,
                    appliesPath: rule.protectedPathPrefix,
                    doubleStarParentMatching: rule.doubleStarParentMatching,
                    appliesCondition: appliesCondition,
                    evaluation: evaluation,
                    authorizationSessionDuration: rule.authorizationSessionDuration
                )
            }
        }
    }

    private static func compileAppliesCondition(_ source: String?) -> Result<CELCompiledProgram?, CELError> {
        guard let source else { return .success(nil) }
        return CELCompiler.compile(source, expecting: .bool).map { $0 }
    }

    private static func appliesCondition(of rule: FAARule) -> String? {
        rule.enforceOnWriteOnly ? CELSourceText.writeAccess : nil
    }

    // The chain is written once for the process and once for the responsible
    // process, because field access on `responsible` type-checks only inside the
    // branch that the `responsible == null` test narrows.
    private static func evaluation(of rule: FAARule) -> String {
        let processChain = decisionChain(for: rule, on: CELSourceText.process)
        guard let selection = signatureTest(rule.responsibleProcessChecks, on: CELSourceText.process) else {
            return processChain
        }
        let responsibleChain = decisionChain(for: rule, on: CELSourceText.responsible)
        let responsibleBranch = "\(CELSourceText.responsible) == null ? \(CELSourceText.deny) : \(responsibleChain)"
        return "\(selection) ? (\(responsibleBranch)) : \(processChain)"
    }

    private static func decisionChain(for rule: FAARule, on process: String) -> String {
        let steps = criteria(of: rule, on: process).map { "\($0.condition) ? \($0.decision) : " }
        return steps.joined() + CELSourceText.deny
    }

    // Same order as decision(for:identifiedSubject:) in FAAPolicy.swift.
    private static func criteria(of rule: FAARule, on process: String) -> [FAARuleCriterion] {
        let ancestor = CELSourceText.ancestor
        let steps: [FAARuleCriterion?] = [
            rule.requireValidSigning ? FAARuleCriterion(condition: "\(process).team_id == \"\"", decision: CELSourceText.deny) : nil,
            membershipTest(rule.allowedProcessPaths, field: "\(process).path").map { FAARuleCriterion(condition: $0, decision: CELSourceText.allow) },
            signatureTest(rule.allowedSignatures, on: process).map { FAARuleCriterion(condition: $0, decision: CELSourceText.allow) },
            signatureTest(rule.authorizedSignatures, on: process).map { FAARuleCriterion(condition: $0, decision: CELSourceText.requireAuthorization) },
            rule.requiresAuthorization ? FAARuleCriterion(condition: "\(process).team_id != \"\"", decision: CELSourceText.requireAuthorization) : nil,
            membershipTest(rule.allowedAncestorProcessPaths, field: "\(ancestor).path").map { FAARuleCriterion(condition: anyAncestor(of: process, matches: $0), decision: CELSourceText.allow) },
            signatureTest(rule.allowedAncestorSignatures, on: ancestor).map { FAARuleCriterion(condition: anyAncestor(of: process, matches: $0), decision: CELSourceText.allow) },
        ]
        return steps.compactMap { $0 }
    }

    private static func anyAncestor(of process: String, matches condition: String) -> String {
        "\(process).ancestors.exists(\(CELSourceText.ancestor), \(condition))"
    }

    // One `in` test for each field keeps the expression shallow for long lists:
    // the parser limits nesting depth and tree height.
    private static func signatureTest(_ signatures: [ProcessSignature], on target: String) -> String? {
        guard !signatures.isEmpty else { return nil }
        let patterns = signatures.map(SignaturePattern.init)
        guard !patterns.contains(.anyProcess) else { return CELSourceText.always }
        let tests = [
            membershipTest(patterns.compactMap(\.exactSignature), field: "\(target).signature"),
            membershipTest(patterns.compactMap(\.teamID), field: "\(target).team_id"),
            membershipTest(patterns.compactMap(\.signingID), field: "\(target).signing_id"),
        ]
        return tests.compactMap { $0 }.joined(separator: " || ")
    }

    private static func membershipTest(_ values: [String], field: String) -> String? {
        guard !values.isEmpty else { return nil }
        let literals = values.map(CELStringLiteral.quoted).joined(separator: ", ")
        return "\(field) in [\(literals)]"
    }
}

private struct FAARuleCriterion {
    let condition: String
    let decision: String
}

private enum CELSourceText {
    static let process = "process"
    static let responsible = "responsible"
    static let ancestor = "ancestor"
    static let allow = "ALLOW"
    static let deny = "DENY"
    static let requireAuthorization = "REQUIRE_AUTHORIZATION"
    static let writeAccess = "access == WRITE"
    static let always = "true"
}

private enum SignaturePattern: Equatable {
    case anyProcess
    case team(String)
    case signingID(String)
    case exact(String)

    private static let wildcard = "*"

    init(_ signature: ProcessSignature) {
        switch (signature.teamID == Self.wildcard, signature.signingID == Self.wildcard) {
        case (true, true): self = .anyProcess
        case (false, true): self = .team(signature.teamID)
        case (true, false): self = .signingID(signature.signingID)
        case (false, false): self = .exact(signature.description)
        }
    }

    var exactSignature: String? {
        guard case .exact(let signature) = self else { return nil }
        return signature
    }

    var teamID: String? {
        guard case .team(let teamID) = self else { return nil }
        return teamID
    }

    var signingID: String? {
        guard case .signingID(let signingID) = self else { return nil }
        return signingID
    }
}
