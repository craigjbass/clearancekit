import Foundation
import Testing
@testable import clearancekit

extension Tag {
    @Tag static var benchmark: Self
}

@Suite("CEL evaluation benchmark", .tags(.benchmark))
struct CELBenchmarkTests {
    private static let requestCount = 10_000
    private static let warmUpCallCount = 1_000
    private static let nanosecondsPerSecond = 1_000_000_000.0
    private static let nanosecondsPerMicrosecond = 1_000.0
    private static let percentile99 = 0.99

    private struct Sample {
        let nanoseconds: Double
        let matchedRuleCount: Int
    }

    private struct Summary {
        let name: String
        let samples: [Sample]

        var meanPerCall: Double { samples.map(\.nanoseconds).reduce(0, +) / Double(samples.count) }

        var p99PerCall: Double { CELBenchmarkTests.percentile(samples.map(\.nanoseconds)) }

        var matchedSamples: [Sample] { samples.filter { $0.matchedRuleCount > 0 } }

        var meanPerRule: Double {
            let matched = matchedSamples
            return matched.map(\.nanoseconds).reduce(0, +) / Double(matched.map(\.matchedRuleCount).reduce(0, +))
        }

        var p99PerRule: Double {
            CELBenchmarkTests.percentile(matchedSamples.map { $0.nanoseconds / Double($0.matchedRuleCount) })
        }

        var callsPerSecond: Double { CELBenchmarkTests.nanosecondsPerSecond / meanPerCall }

        var report: String {
            let microseconds = CELBenchmarkTests.nanosecondsPerMicrosecond
            return "\(name): \(samples.count) calls, \(matchedSamples.count) with a matching rule, "
                + "\(Int(callsPerSecond)) calls/s; per call mean \(meanPerCall / microseconds) us, p99 \(p99PerCall / microseconds) us; "
                + "per matched rule mean \(meanPerRule / microseconds) us, p99 \(p99PerRule / microseconds) us"
        }
    }

    private static func percentile(_ values: [Double]) -> Double {
        let sorted = values.sorted()
        let index = min(sorted.count - 1, Int(Double(sorted.count) * percentile99))
        return sorted[index]
    }

    private static func requestSample() -> [FAARuleTranslationEquivalenceTests.Scenario] {
        let all = FAARuleTranslationEquivalenceTests.scenarios
        let stride = all.count / requestCount
        return (0..<requestCount).map { all[$0 * stride] }
    }

    private static func matchedRuleCount(_ scenario: FAARuleTranslationEquivalenceTests.Scenario, rules: [CELRule]) -> Int {
        let paths = [scenario.path] + (scenario.secondaryPath.map { [$0] } ?? [])
        return paths.reduce(0) { total, path in
            total + rules.filter { pathIsProtected(path, by: $0.appliesPath) }.count
        }
    }

    private static func time(name: String, matchedRuleCounts: [Int], call: (Int) -> Void) -> Summary {
        for index in 0..<warmUpCallCount { call(index % matchedRuleCounts.count) }
        let clock = ContinuousClock()
        let samples = matchedRuleCounts.indices.map { index -> Sample in
            let elapsed = clock.measure { call(index) }
            let nanoseconds = Double(elapsed.components.seconds) * nanosecondsPerSecond + Double(elapsed.components.attoseconds) / 1_000_000_000
            return Sample(nanoseconds: nanoseconds, matchedRuleCount: matchedRuleCounts[index])
        }
        return Summary(name: name, samples: samples)
    }

    private static func stressRule() -> FAARule {
        let count = 500
        let signatures = (0..<count).map { ProcessSignature(teamID: "TEAM\($0)", signingID: "com.example.app\($0)") }
        let ancestorPaths = (0..<count).map { "/Applications/Example\($0).app/Contents/MacOS/Example\($0)" }
        return FAARule(
            protectedPathPrefix: "/protected",
            allowedSignatures: signatures,
            allowedAncestorProcessPaths: ancestorPaths,
            allowedAncestorSignatures: signatures,
            authorizedSignatures: signatures
        )
    }

    private struct EvaluationJob {
        let rule: CELRule
        let context: CELEvaluationContext
    }

    private static func makeContext(_ request: CELPolicyRequest) -> CELEvaluationContext {
        CELEvaluationContext(
            path: request.path,
            access: request.access,
            operation: request.operation,
            process: request.process,
            processAncestors: request.processAncestors,
            responsible: request.responsible,
            responsibleAncestors: request.responsibleAncestors
        )
    }

    private static func timeEach(count: Int, call: (Int) -> Void) -> [Double] {
        for index in 0..<min(warmUpCallCount, count) { call(index) }
        let clock = ContinuousClock()
        return (0..<count).map { index in
            let elapsed = clock.measure { call(index) }
            return Double(elapsed.components.seconds) * nanosecondsPerSecond + Double(elapsed.components.attoseconds) / 1_000_000_000
        }
    }

    private static func describe(_ name: String, _ nanoseconds: [Double]) -> String {
        let mean = nanoseconds.reduce(0, +) / Double(nanoseconds.count)
        return "\(name): \(nanoseconds.count) calls, mean \(mean / nanosecondsPerMicrosecond) us, p99 \(percentile(nanoseconds) / nanosecondsPerMicrosecond) us"
    }

    private static func breakdownReports(rules: [CELRule], requests: [CELPolicyRequest]) -> [String] {
        let jobs = requests.flatMap { request in
            rules.filter { pathIsProtected(request.path, by: $0.appliesPath) }.map { EvaluationJob(rule: $0, context: makeContext(request)) }
        }
        var sink = 0
        let evaluationTimes = timeEach(count: jobs.count) { index in
            let job = jobs[index]
            if let appliesCondition = job.rule.appliesCondition, case .success = appliesCondition.expression.evaluate(job.context) { sink += 1 }
            if case .success = job.rule.evaluation.expression.evaluate(job.context) { sink += 1 }
        }
        let contextTimes = timeEach(count: requests.count) { index in
            if makeContext(requests[index]).path.isEmpty { sink += 1 }
        }
        let literalPattern = "/Library/Application Support/clearancekit"
        let globPattern = "/eq/all-nested/**/secret"
        let literalTimes = timeEach(count: requests.count) { index in
            if pathIsProtected(requests[index].path, by: literalPattern) { sink += 1 }
        }
        let globTimes = timeEach(count: requests.count) { index in
            if pathIsProtected(requests[index].path, by: globPattern) { sink += 1 }
        }
        return [
            describe("expression evaluation per matched rule (applies + evaluation, primary path)", evaluationTimes),
            describe("CELEvaluationContext construction", contextTimes),
            describe("pathIsProtected literal prefix", literalTimes),
            describe("pathIsProtected glob", globTimes),
            "breakdown sink \(sink)",
        ]
    }

    @Test("times CELPolicy.decide and checkFAAPolicy on generated requests")
    func timesDecideAgainstCheckFAAPolicy() throws {
        let faaRules = FAARuleTranslationEquivalenceTests.rules
        let compiled = try faaRules.map { try FAARuleTranslator.compile($0).get() }
        let policy = CELPolicy(rules: compiled)
        let scenarios = Self.requestSample()
        let requests = scenarios.map { FAARuleTranslationEquivalenceTests.request(for: $0) }
        let matchedRuleCounts = scenarios.map { Self.matchedRuleCount($0, rules: compiled) }
        var sink = 0

        let celSummary = Self.time(name: "CELPolicy.decide", matchedRuleCounts: matchedRuleCounts) { index in
            if case .noRuleApplies = policy.decide(requests[index]) { sink += 1 }
        }
        let faaSummary = Self.time(name: "checkFAAPolicy", matchedRuleCounts: matchedRuleCounts) { index in
            let scenario = scenarios[index]
            if case .noRuleApplies = checkFAAPolicy(
                rules: faaRules,
                path: scenario.path,
                secondaryPath: scenario.secondaryPath,
                reach: scenario.reach,
                subject: scenario.subject,
                accessKind: scenario.accessKind
            ) { sink += 1 }
        }

        let pathMatchingSummary = Self.time(name: "path matching only", matchedRuleCounts: matchedRuleCounts) { index in
            sink += Self.matchedRuleCount(scenarios[index], rules: compiled)
        }

        let largestCost = compiled.flatMap { [$0.evaluation.cost] + ($0.appliesCondition.map { [$0.cost] } ?? []) }.max { ($0.fixed, $0.perAncestor) < ($1.fixed, $1.perAncestor) }
        print("BENCHMARK \(compiled.count) rules, \(requests.count) requests, sink \(sink)")
        print("BENCHMARK \(celSummary.report)")
        print("BENCHMARK \(faaSummary.report)")
        print("BENCHMARK \(pathMatchingSummary.report)")
        for line in Self.breakdownReports(rules: compiled, requests: requests) { print("BENCHMARK \(line)") }
        let stressRule = try FAARuleTranslator.compile(Self.stressRule()).get()
        print("BENCHMARK 500-item stress rule evaluation cost \(stressRule.evaluation.cost), applies cost \(String(describing: stressRule.appliesCondition?.cost))")
        print("BENCHMARK largest evaluation cost \(String(describing: largestCost)), limit \(CELCostLimit.faaRule)")
        #expect(celSummary.samples.count == Self.requestCount)
    }
}
