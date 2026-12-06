import Testing
@testable import clearancekit

private struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        state = seed
    }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var mixed = state
        mixed = (mixed ^ (mixed >> 30)) &* 0xBF58_476D_1CE4_E5B9
        mixed = (mixed ^ (mixed >> 27)) &* 0x94D0_49BB_1331_11EB
        return mixed ^ (mixed >> 31)
    }
}

private enum CELFuzzSettings {
    static let seed: UInt64 = 0xC1EA_4A5C_E10D
    static let inputCount = 20_000
    static let longestTokenSequence = 40
    static let longestByteSequence = 96
    static let mutationCount = 3
    static let minimumAcceptedCount = 20
}

private enum CELFuzzInputKind: Int, CaseIterable {
    case randomTokens
    case randomBytes
    case mutatedRule
}

private enum CELFuzzVocabulary {
    static let tokens: [String] = [
        "path", "access", "operation", "process", "responsible", "ancestors", "team_id", "signing_id", "signature",
        "READ", "WRITE", "ALLOW", "DENY", "REQUIRE_AUTHORIZATION", "a", "b", "x", "foo",
        "true", "false", "null", "in", "exists", "all", "map", "filter", "matches", "startsWith", "endsWith", "contains", "size",
        "0", "1", "42", "9223372036854775807", "9223372036854775808", "99999999999999999999", "1.5", "1u", "0x1F",
        "\"\"", "\"/etc/hosts\"", "\"apple\"", "\"apple:com.apple.vim\"", "\"\\u00e9\"", "\"\\q\"", "\"unterminated", "'single'",
        "==", "!=", "<", "<=", ">", ">=", "&&", "||", "!", "?", ":", ".", ",", "(", ")", "[", "]",
        "+", "-", "*", "/", "%", "{", "}", "=", "&", "|", "@", "#", "$", "\\", "`", "~", "^", ";"
    ]

    static let validRules: [[String]] = [
        ["path", "==", "\"/etc/hosts\"", "?", "ALLOW", ":", "DENY"],
        ["process", ".", "signature", "in", "[", "\"X:Y\"", ",", "\"apple:com.apple.vim\"", "]", "?", "ALLOW", ":", "DENY"],
        ["responsible", "==", "null", "?", "DENY", ":", "(", "responsible", ".", "team_id", "==", "\"apple\"", "?", "ALLOW", ":", "DENY", ")"],
        ["process", ".", "ancestors", ".", "exists", "(", "a", ",", "a", ".", "path", "==", "\"/sbin/launchd\"", ")", "?", "ALLOW", ":", "DENY"],
        ["process", ".", "ancestors", ".", "all", "(", "a", ",", "a", ".", "team_id", "==", "\"apple\"", ")", "&&", "access", "==", "WRITE", "?", "REQUIRE_AUTHORIZATION", ":", "ALLOW"],
        ["path", ".", "startsWith", "(", "\"/etc\"", ")", "&&", "!", "path", ".", "endsWith", "(", "\"hosts\"", ")", "||", "size", "(", "path", ")", ">", "3", "?", "ALLOW", ":", "DENY"],
        ["[", "\"/etc\"", ",", "\"/usr\"", "]", ".", "exists", "(", "p", ",", "path", ".", "contains", "(", "p", ")", ")", "?", "DENY", ":", "ALLOW"],
        ["size", "(", "path", ")", "in", "[", "1", ",", "10", ",", "-1", "]", "&&", "operation", "!=", "\"open\"", "?", "ALLOW", ":", "DENY"]
    ]
}

@Suite("CEL fuzz")
struct CELFuzzTests {
    private static let ancestors = [
        CELProcessFacts(path: "/bin/zsh", teamID: "apple", signingID: "com.apple.zsh"),
        CELProcessFacts(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd")
    ]

    private static func makeContext() -> CELEvaluationContext {
        CELEvaluationContext(
            path: "/etc/hosts",
            access: .write,
            operation: "rename",
            process: CELProcessFacts(path: "/usr/bin/vim", teamID: "apple", signingID: "com.apple.vim"),
            processAncestors: { ancestors },
            responsible: CELProcessFacts(path: "/sbin/launchd", teamID: "apple", signingID: "com.apple.xpc.launchd"),
            responsibleAncestors: { ancestors }
        )
    }

    private static func randomTokenSource(_ generator: inout SplitMix64) -> String {
        let length = Int.random(in: 1...CELFuzzSettings.longestTokenSequence, using: &generator)
        let separator = Bool.random(using: &generator) ? " " : ""
        return (0..<length)
            .map { _ in CELFuzzVocabulary.tokens.randomElement(using: &generator) ?? "" }
            .joined(separator: separator)
    }

    private static func randomByteSource(_ generator: inout SplitMix64) -> String {
        let length = Int.random(in: 0...CELFuzzSettings.longestByteSequence, using: &generator)
        let bytes = (0..<length).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func mutatedRuleSource(_ generator: inout SplitMix64) -> String {
        var tokens = CELFuzzVocabulary.validRules.randomElement(using: &generator) ?? []
        for _ in 0..<Int.random(in: 1...CELFuzzSettings.mutationCount, using: &generator) {
            mutate(&tokens, using: &generator)
        }
        return tokens.joined(separator: " ")
    }

    private static func mutate(_ tokens: inout [String], using generator: inout SplitMix64) {
        guard !tokens.isEmpty else { return }
        let position = Int.random(in: 0..<tokens.count, using: &generator)
        let other = Int.random(in: 0..<tokens.count, using: &generator)
        switch Int.random(in: 0..<3, using: &generator) {
        case 0: tokens.remove(at: position)
        case 1: tokens.insert(tokens[position], at: position)
        default: tokens.swapAt(position, other)
        }
    }

    private static func source(of kind: CELFuzzInputKind, _ generator: inout SplitMix64) -> String {
        switch kind {
        case .randomTokens: return randomTokenSource(&generator)
        case .randomBytes: return randomByteSource(&generator)
        case .mutatedRule: return mutatedRuleSource(&generator)
        }
    }

    @Test("every valid seed rule compiles")
    func validSeedRulesCompile() {
        for tokens in CELFuzzVocabulary.validRules {
            let source = tokens.joined(separator: " ")
            guard case .failure(let error) = CELCompiler.compile(source, expecting: .decision) else { continue }
            Issue.record("seed rule does not compile: \(source): \(error)")
        }
    }

    @Test("compile returns a value for 20,000 generated inputs and accepted programs stay inside the cost limit")
    func compileNeverCrashesAndAcceptedProgramsStayInsideCostLimit() {
        var generator = SplitMix64(seed: CELFuzzSettings.seed)
        let context = Self.makeContext()
        var acceptedCount = 0
        var costViolations: [String] = []
        for index in 0..<CELFuzzSettings.inputCount {
            let kinds = CELFuzzInputKind.allCases
            let source = Self.source(of: kinds[index % kinds.count], &generator)
            let expected: CELType = index.isMultiple(of: 2) ? .decision : .bool
            guard case .success(let program) = CELCompiler.compile(source, expecting: expected) else { continue }
            acceptedCount += 1
            if program.cost.exceeds(.faaRule) {
                costViolations.append(source)
            }
            _ = program.expression.evaluate(context)
        }
        #expect(costViolations.isEmpty, "programs above the cost limit: \(costViolations.prefix(3))")
        #expect(acceptedCount >= CELFuzzSettings.minimumAcceptedCount, "only \(acceptedCount) generated inputs compiled")
    }
}
