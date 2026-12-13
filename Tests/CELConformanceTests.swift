import Testing

// Known deliberate deviations from the CEL language definition. The cases below match these:
// - String ==, ordering, startsWith, endsWith and contains use Swift String semantics
//   (canonical equivalence). size counts Unicode scalars.
// - matches, map, filter, maps, doubles, uint, bytes and timestamps are rejected as unsupported.
// - Valid CEL forms that are rejected: list equality ([1] == [1]), an empty list (1 in []),
//   and membership of a process record (process in [process]).
// - A type error that CEL reports at run time is a compile error here, because the type checker is strict.

private enum CELErrorKind: Equatable, Sendable {
    case sourceTooLong
    case unterminatedString
    case invalidEscape
    case nestingTooDeep
    case expressionTooTall
    case evaluationFailed
    case integerOverflow
    case unexpectedCharacter
    case unexpectedToken
    case unknownIdentifier
    case unknownField
    case unknownFunction
    case typeMismatch
    case unsupportedFeature
    case wrongResultType
    case costLimitExceeded
    case internalInvariant

    init(_ error: CELError) {
        switch error {
        case .integerOverflow: self = .integerOverflow
        case .unexpectedCharacter: self = .unexpectedCharacter
        case .unexpectedToken: self = .unexpectedToken
        case .unknownIdentifier: self = .unknownIdentifier
        case .unknownField: self = .unknownField
        case .unknownFunction: self = .unknownFunction
        case .typeMismatch: self = .typeMismatch
        case .unsupportedFeature: self = .unsupportedFeature
        case .wrongResultType: self = .wrongResultType
        case .costLimitExceeded: self = .costLimitExceeded
        case .sourceTooLong: self = .sourceTooLong
        case .unterminatedString: self = .unterminatedString
        case .invalidEscape: self = .invalidEscape
        case .nestingTooDeep: self = .nestingTooDeep
        case .expressionTooTall: self = .expressionTooTall
        case .evaluationFailed: self = .evaluationFailed
        case .internalInvariant: self = .internalInvariant
        }
    }
}

private enum CELConformanceExpectation: Sendable {
    case value(CELValue)
    case compileFails(CELErrorKind)
}

private enum CELConformanceScenario: Sendable {
    case twoAncestors
    case noAncestors
    case knownResponsible
}

private struct CELConformanceCase: Sendable, CustomTestStringConvertible {
    let source: String
    let expecting: CELType
    let scenario: CELConformanceScenario
    let expectation: CELConformanceExpectation

    init(
        _ source: String,
        expecting: CELType = .bool,
        scenario: CELConformanceScenario = .twoAncestors,
        _ expectation: CELConformanceExpectation
    ) {
        self.source = source
        self.expecting = expecting
        self.scenario = scenario
        self.expectation = expectation
    }

    var testDescription: String { source }
}

private let isTrue = CELConformanceExpectation.value(.bool(true))
private let isFalse = CELConformanceExpectation.value(.bool(false))

@Suite("CEL conformance")
struct CELConformanceTests {
    private static let editor = CELProcessFacts(path: "/usr/bin/vim", teamID: "apple", signingID: "com.apple.vim")
    private static let launchd = CELProcessFacts(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd")
    private static let shell = CELProcessFacts(path: "/bin/zsh", teamID: "apple", signingID: "com.apple.zsh")

    private static func context(_ scenario: CELConformanceScenario) -> CELEvaluationContext {
        let ancestors: [CELProcessFacts]
        let responsible: CELProcessFacts?
        switch scenario {
        case .twoAncestors:
            ancestors = [shell, launchd]
            responsible = nil
        case .noAncestors:
            ancestors = []
            responsible = nil
        case .knownResponsible:
            ancestors = [shell, launchd]
            responsible = launchd
        }
        return CELEvaluationContext(
            path: "/etc/hosts",
            access: .write,
            operation: "rename",
            process: editor,
            processAncestors: { ancestors },
            responsible: { responsible },
            responsibleAncestors: { [launchd] }
        )
    }

    private static let precedenceCases: [CELConformanceCase] = [
        .init("true || false && false", isTrue),
        .init("(true || false) && false", isFalse),
        .init("false && false || true", isTrue),
        .init("!true || true", isTrue),
        .init("!(true || true)", isFalse),
        .init("1 < 2 == true", isTrue),
        .init("1 == 1 && 2 > 1 || false", isTrue),
        .init("false ? true : true || false", isTrue),
        .init("1 in [1, 2] && 3 in [3]", isTrue),
        .init("!false && !false", isTrue),
        .init("true ? false : true ? true : false", isFalse),
        .init("false ? true : false ? true : true", isTrue)
    ]

    // Narrowing is the only way to read a field of responsible, so a null-dereference cannot reach run time.
    // The absorption rules for errors under && and || are pinned at IR level in CELTreeInterpreterTests.
    private static let logicalCases: [CELConformanceCase] = [
        .init("false && true", isFalse),
        .init("true && true", isTrue),
        .init("false || true", isTrue),
        .init("false || false", isFalse),
        .init("true || false", isTrue),
        .init(#"false && responsible.path == "x""#, .compileFails(.typeMismatch)),
        .init(#"responsible.path == "x" && false"#, .compileFails(.typeMismatch)),
        .init(#"true || responsible.path == "x""#, .compileFails(.typeMismatch)),
        .init(#"responsible != null && responsible.path == "x""#, .compileFails(.typeMismatch)),
        .init(#"responsible == null ? false : responsible.path == "/sbin/launchd" && true"#, scenario: .knownResponsible, isTrue),
        .init(#"responsible == null ? false : responsible.path == "/sbin/launchd" && true"#, isFalse),
        .init(#"responsible != null ? (responsible.path == "x" || true) : true"#, scenario: .knownResponsible, isTrue),
        .init("1 && true", .compileFails(.typeMismatch)),
        .init(#"true || "a""#, .compileFails(.typeMismatch)),
        .init("!1", .compileFails(.typeMismatch))
    ]

    private static let conditionalCases: [CELConformanceCase] = [
        .init("size(path) == 10 ? 1 : 2", expecting: .int, .value(.int(1))),
        .init("false ? 1 : 2", expecting: .int, .value(.int(2))),
        .init(#"size(path) > 3 ? "long" : "short""#, expecting: .string, .value(.string("long"))),
        .init("true ? true : responsible.path == \"x\"", .compileFails(.typeMismatch)),
        .init(#"responsible == null ? false : responsible.path == "/sbin/launchd""#, scenario: .knownResponsible, isTrue),
        .init("access == WRITE ? REQUIRE_AUTHORIZATION : ALLOW", expecting: .decision, .value(.decision(.requireAuthorization))),
        .init(#"path == "/etc/hosts" ? DENY : ALLOW"#, expecting: .decision, .value(.decision(.deny))),
        .init("1 ? 2 : 3", expecting: .int, .compileFails(.typeMismatch)),
        .init(#"true ? 1 : "a""#, expecting: .int, .compileFails(.typeMismatch)),
        .init("true ? ALLOW : 1", expecting: .decision, .compileFails(.typeMismatch)),
        .init("responsible.path == \"x\" ? 1 : 2", expecting: .int, .compileFails(.typeMismatch))
    ]

    private static let membershipCases: [CELConformanceCase] = [
        .init("2 in [1, 2, 3]", isTrue),
        .init("4 in [1, 2, 3]", isFalse),
        .init(#""a" in ["a", "b"]"#, isTrue),
        .init(#""c" in ["a", "b"]"#, isFalse),
        .init(#"path in ["/etc/hosts"]"#, isTrue),
        .init(#"path in ["/etc/passwd", "/etc/hosts"]"#, isTrue),
        .init(#""" in [""]"#, isTrue),
        .init("ALLOW in [DENY, ALLOW]", isTrue),
        .init("READ in [WRITE]", isFalse),
        .init("true in [false, true]", isTrue),
        .init("-1 in [-1, 1]", isTrue),
        .init(#"1 in ["a"]"#, .compileFails(.typeMismatch)),
        .init(#""a" in [1, 2]"#, .compileFails(.typeMismatch)),
        .init(#""a" in "abc""#, .compileFails(.typeMismatch)),
        .init("1 in []", .compileFails(.typeMismatch)),
        .init(#"[1, "a"]"#, expecting: .list(.int), .compileFails(.typeMismatch)),
        .init("[1] == [1]", .compileFails(.unsupportedFeature)),
        .init("process in [process]", .compileFails(.unsupportedFeature))
    ]

    private static let stringCases: [CELConformanceCase] = [
        .init(#"path.startsWith("/etc")"#, isTrue),
        .init(#"path.startsWith("etc")"#, isFalse),
        .init(#"path.endsWith("hosts")"#, isTrue),
        .init(#"path.endsWith("host")"#, isFalse),
        .init(#"path.contains("c/h")"#, isTrue),
        .init(#"path.contains("passwd")"#, isFalse),
        .init(#"path.contains("")"#, isTrue),
        .init(#""".startsWith("")"#, isTrue),
        .init(#""".endsWith("a")"#, isFalse),
        .init(#""ABC".startsWith("abc")"#, isFalse),
        .init(#"startsWith("a")"#, .compileFails(.unknownFunction)),
        .init("path.startsWith(1)", .compileFails(.typeMismatch)),
        .init(#"1.startsWith("a")"#, .compileFails(.typeMismatch)),
        .init("size(path) == 10", isTrue),
        .init("path.size() == 10", isTrue),
        .init(#"size("") == 0"#, isTrue),
        .init(#"size("é") == 1"#, isTrue),
        .init(#"size("é") == 2"#, isTrue),
        .init("size(1)", expecting: .int, .compileFails(.typeMismatch)),
        .init(#"path.length() == 10"#, .compileFails(.unknownFunction)),
        .init(#"path.matches("/etc.*")"#, .compileFails(.unsupportedFeature)),
        .init(#"path.matches_glob("/etc/*")"#, .compileFails(.unsupportedFeature)),
        .init(#""a" == "a""#, isTrue),
        .init(#""a" == "A""#, isFalse),
        .init(#""a" != "b""#, isTrue),
        .init(#""é" == "é""#, isTrue),
        .init(#""a" < "b""#, isTrue),
        .init(#""abc" < "abd""#, isTrue),
        .init(#""b" < "a""#, isFalse),
        .init(#""" < "a""#, isTrue),
        .init(#""b" >= "b""#, isTrue),
        .init(#""a" > "b""#, isFalse),
        .init(#""a" <= "a""#, isTrue),
        .init(#""a\"b" == "a\"b""#, isTrue),
        .init(#""tab\there".contains("\t")"#, isTrue),
        .init(#"process.signature == "apple:com.apple.vim""#, isTrue),
        .init(#"process.team_id == "apple" && process.signing_id == "com.apple.vim""#, isTrue)
    ]

    private static let macroCases: [CELConformanceCase] = [
        .init(#"["a", "b"].exists(x, x == "b")"#, isTrue),
        .init(#"["a"].exists(x, x == "z")"#, isFalse),
        .init(#"["a", "b"].all(x, x != "z")"#, isTrue),
        .init(#"["a", "b"].all(x, x == "a")"#, isFalse),
        .init(#"process.ancestors.exists(a, a.path == "/sbin/launchd")"#, isTrue),
        .init(#"process.ancestors.exists(a, a.path == "/nowhere")"#, isFalse),
        .init(#"process.ancestors.all(a, a.team_id == "apple")"#, isTrue),
        .init(#"process.ancestors.all(a, a.path == "/bin/zsh")"#, isFalse),
        .init(#"process.ancestors.exists(a, a.path == "/bin/zsh")"#, scenario: .noAncestors, isFalse),
        .init(#"process.ancestors.all(a, a.path == "/bin/zsh")"#, scenario: .noAncestors, isTrue),
        .init(#"process.ancestors.exists(a, responsible.path == "x")"#, .compileFails(.typeMismatch)),
        .init(#"process.ancestors.all(a, responsible == null ? false : responsible.path == a.path)"#, isFalse),
        .init(#"process.ancestors.exists(a, responsible == null ? false : responsible.path == a.path)"#, scenario: .knownResponsible, isTrue),
        .init(#"responsible.ancestors.exists(a, a.path == "/sbin/launchd")"#, .compileFails(.typeMismatch)),
        .init(#"responsible == null ? false : responsible.ancestors.exists(a, a.path == "/sbin/launchd")"#, scenario: .knownResponsible, isTrue),
        .init(#"process.ancestors.exists(a, process.ancestors.exists(b, b.path == a.path))"#, isTrue),
        .init(#"path.exists(c, c == "a")"#, .compileFails(.unsupportedFeature)),
        .init("process.ancestors.exists(a, a.path)", .compileFails(.typeMismatch)),
        .init(#"process.ancestors.exists(path, path == "x")"#, .compileFails(.unsupportedFeature)),
        .init(#"process.ancestors.exists(a.b, true)"#, .compileFails(.unsupportedFeature)),
        .init(#"process.ancestors.exists(a, a.pid == "x")"#, .compileFails(.unknownField)),
        .init(#"process.ancestors.map(a, a.path)"#, expecting: .list(.string), .compileFails(.unsupportedFeature)),
        .init(#"process.ancestors.filter(a, a.path == "x")"#, expecting: .list(.ancestor), .compileFails(.unsupportedFeature)),
        .init("process.ancestors.exists(a, a == null)", .compileFails(.typeMismatch))
    ]

    private static let nullCases: [CELConformanceCase] = [
        .init("responsible == null", isTrue),
        .init("responsible != null", isFalse),
        .init("null == responsible", isTrue),
        .init("responsible == null", scenario: .knownResponsible, isFalse),
        .init("responsible != null", scenario: .knownResponsible, isTrue),
        .init(#"responsible == null ? false : responsible.team_id == "apple""#, scenario: .knownResponsible, isTrue),
        .init(#"responsible == null ? false : responsible.team_id == "apple""#, isFalse),
        .init(#"responsible != null ? responsible.team_id == "apple" : true"#, isTrue),
        .init(#"responsible != null && responsible.team_id == "apple""#, .compileFails(.typeMismatch)),
        .init("path == null", .compileFails(.typeMismatch)),
        .init("process == null", .compileFails(.typeMismatch)),
        .init("1 != null", .compileFails(.typeMismatch)),
        .init("null", expecting: .null, .value(.null)),
        .init("null", .wrongResultTypeCase)
    ]

    private static let integerCases: [CELConformanceCase] = [
        .init("1 < 2", isTrue),
        .init("2 < 1", isFalse),
        .init("2 <= 2", isTrue),
        .init("3 <= 2", isFalse),
        .init("3 > 2", isTrue),
        .init("2 >= 3", isFalse),
        .init("1 == 1", isTrue),
        .init("1 != 2", isTrue),
        .init("1 != 1", isFalse),
        .init("-1 < 0", isTrue),
        .init("-5 <= -5", isTrue),
        .init("-5 < -6", isFalse),
        .init("9223372036854775807 > 0", isTrue),
        .init("-9223372036854775807 < 0", isTrue),
        .init("9223372036854775808 > 0", .compileFails(.integerOverflow)),
        .init("-9223372036854775808 < 0", isTrue),
        .init("-9223372036854775808 < -9223372036854775807", isTrue),
        .init(#""é" == "é""#, isTrue),
        .init("1 < \"a\"", .compileFails(.typeMismatch)),
        .init("true < false", .compileFails(.typeMismatch)),
        .init("1 == \"1\"", .compileFails(.typeMismatch)),
        .init("1 + 2 == 3", .compileFails(.unexpectedCharacter)),
        .init("4 / 2 == 2", .compileFails(.unexpectedCharacter)),
        .init("-path == 1", .compileFails(.unsupportedFeature)),
        .init("1.5 < 2", .compileFails(.unexpectedToken)),
        .init("1u == 1", .compileFails(.unexpectedToken)),
        .init("size(path) == 10 && size(path) >= 10 && size(path) < 11", isTrue)
    ]

    private static let environmentCases: [CELConformanceCase] = [
        .init(#"path == "/etc/hosts" && operation == "rename""#, isTrue),
        .init("access == WRITE", isTrue),
        .init("access == READ", isFalse),
        .init("access != READ", isTrue),
        .init("ALLOW == ALLOW", isTrue),
        .init("ALLOW != DENY", isTrue),
        .init("DENY == REQUIRE_AUTHORIZATION", isFalse),
        .init("access == ALLOW", .compileFails(.typeMismatch)),
        .init("true == true", isTrue),
        .init("true != false", isTrue),
        .init("foo", .compileFails(.unknownIdentifier)),
        .init("process.pid == 1", .compileFails(.unknownField)),
        .init("path.team_id == \"a\"", .compileFails(.typeMismatch)),
        .init("1", .compileFails(.wrongResultType)),
        .init("ALLOW", .compileFails(.wrongResultType)),
        .init("", .compileFails(.unexpectedToken)),
        .init("true true", .compileFails(.unexpectedToken)),
        .init("(true", .compileFails(.unexpectedToken)),
        .init("{\"a\": 1}", .compileFails(.unexpectedCharacter)),
        .init("b\"abc\" == b\"abc\"", .compileFails(.unexpectedToken)),
        .init("timestamp(\"2020-01-01T00:00:00Z\") == null", .compileFails(.unknownFunction)),
        .init("double(1) < 2", .compileFails(.unknownFunction))
    ]

    private func run(_ conformanceCase: CELConformanceCase) {
        let compiled = CELCompiler.compile(conformanceCase.source, expecting: conformanceCase.expecting)
        switch (compiled, conformanceCase.expectation) {
        case (.failure(let error), .compileFails(let kind)):
            #expect(CELErrorKind(error) == kind, "\(error)")
        case (.failure(let error), _):
            Issue.record("unexpected compile failure: \(error)")
        case (.success, .compileFails(let kind)):
            Issue.record("expected compile failure \(kind)")
        case (.success(let program), .value(let expected)):
            #expect(program.expression.evaluate(Self.context(conformanceCase.scenario)) == .success(expected))
        }
    }

    @Test("operator precedence", arguments: precedenceCases)
    private func operatorPrecedence(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("&& and ||", arguments: logicalCases)
    private func logicalErrors(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("conditional operator", arguments: conditionalCases)
    private func conditionals(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("in on lists", arguments: membershipCases)
    private func membership(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("string functions and comparison", arguments: stringCases)
    private func strings(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("exists and all", arguments: macroCases)
    private func macros(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("null equality", arguments: nullCases)
    private func nulls(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("integer comparison and unsupported numeric forms", arguments: integerCases)
    private func integers(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }

    @Test("environment, constants and unsupported syntax", arguments: environmentCases)
    private func environment(_ conformanceCase: CELConformanceCase) { run(conformanceCase) }
}

private extension CELConformanceExpectation {
    static let wrongResultTypeCase = CELConformanceExpectation.compileFails(.wrongResultType)
}
