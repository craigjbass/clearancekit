enum CELRuleTestResult: Equatable, Sendable {
    case passed
    case failed(actual: CELRuleTestOutcome)
    case runFailed(CELError)
}

enum CELRuleTestRunner {
    static func run(_ tests: [CELRuleTestCase], against rule: CELRule) -> [CELRuleTestResult] {
        let policy = CELPolicy(rules: [rule])
        return tests.map { result(of: $0, policy: policy) }
    }

    private static func result(of testCase: CELRuleTestCase, policy: CELPolicy) -> CELRuleTestResult {
        switch policy.decide(request(for: testCase)) {
        case .noRuleApplies:
            return compare(.notApplicable, with: testCase.expected)
        case .decided(let verdict):
            return compare(outcome(of: verdict.decision), with: testCase.expected)
        case .failed(let error, _):
            return .runFailed(error)
        }
    }

    private static func compare(_ actual: CELRuleTestOutcome, with expected: CELRuleTestOutcome) -> CELRuleTestResult {
        actual == expected ? .passed : .failed(actual: actual)
    }

    private static func outcome(of decision: CELDecision) -> CELRuleTestOutcome {
        switch decision {
        case .allow: return .allow
        case .deny: return .deny
        case .requireAuthorization: return .requireAuthorization
        }
    }

    private static func request(for testCase: CELRuleTestCase) -> CELPolicyRequest {
        let process = testCase.process
        let responsible = testCase.responsible
        return CELPolicyRequest(
            path: testCase.event.path,
            secondaryPath: nil,
            reach: .singlePath,
            access: accessKind(of: testCase.event.access),
            operation: testCase.event.operation.rawValue,
            process: facts(of: process),
            responsible: { responsible.map(facts(of:)) },
            processAncestors: { process.ancestors.map(facts(of:)) },
            responsibleAncestors: { (responsible?.ancestors ?? []).map(facts(of:)) }
        )
    }

    private static func accessKind(of access: CELRuleTestAccess) -> CELAccessKind {
        switch access {
        case .read: return .read
        case .write: return .write
        }
    }

    private static func facts(of process: CELRuleTestProcess) -> CELProcessFacts {
        CELProcessFacts(path: process.path, teamID: process.teamID, signingID: process.signingID)
    }

    private static func facts(of ancestor: CELRuleTestAncestor) -> CELProcessFacts {
        CELProcessFacts(path: ancestor.path, teamID: ancestor.teamID, signingID: ancestor.signingID)
    }
}
