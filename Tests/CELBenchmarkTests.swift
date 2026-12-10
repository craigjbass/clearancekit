import Foundation
import Testing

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
    private static let attosecondsPerNanosecond = 1_000_000_000.0
    private static let batchSize = 1_000
    private static let batchSampleCount = 200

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
        let nanoseconds = timeEach(count: matchedRuleCounts.count, call: call)
        let samples = zip(nanoseconds, matchedRuleCounts).map { Sample(nanoseconds: $0, matchedRuleCount: $1) }
        return Summary(name: name, samples: samples)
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
            return nanoseconds(of: elapsed)
        }
    }

    private static func nanoseconds(of duration: Duration) -> Double {
        Double(duration.components.seconds) * nanosecondsPerSecond + Double(duration.components.attoseconds) / attosecondsPerNanosecond
    }

    // One clock reading covers batchSize calls, so a sub-microsecond call is not
    // lost in the timer resolution. Each sample is the per-call mean of its batch.
    private static func timeBatched(caseCount: Int, call: (Int) -> Void) -> [Double] {
        for index in 0..<warmUpCallCount { call(index % caseCount) }
        let clock = ContinuousClock()
        return (0..<batchSampleCount).map { sampleIndex in
            let elapsed = clock.measure {
                for offset in 0..<batchSize { call((sampleIndex * batchSize + offset) % caseCount) }
            }
            return nanoseconds(of: elapsed) / Double(batchSize)
        }
    }

    private static func describeBatched(_ name: String, _ nanoseconds: [Double], subtracting baseline: [Double] = []) -> String {
        let baselineMean = baseline.isEmpty ? 0 : baseline.reduce(0, +) / Double(baseline.count)
        let adjusted = nanoseconds.map { $0 - baselineMean }
        let mean = adjusted.reduce(0, +) / Double(adjusted.count)
        return "\(name): \(adjusted.count) batches of \(batchSize), per call mean \(mean / nanosecondsPerMicrosecond) us, p99 of batch means \(percentile(adjusted) / nanosecondsPerMicrosecond) us, baseline \(baselineMean / nanosecondsPerMicrosecond) us"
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
        let baselineTimes = timeBatched(caseCount: requests.count) { index in
            sink &+= index
        }
        let contextTimes = timeBatched(caseCount: requests.count) { index in
            sink &+= ObjectIdentifier(makeContext(requests[index])).hashValue
        }
        // The sampled paths mostly do not match these patterns, so both calls mostly exit early.
        let literalPattern = "/Library/Application Support/clearancekit"
        let globPattern = "/eq/all-nested/**/secret"
        let literalTimes = timeBatched(caseCount: requests.count) { index in
            if pathIsProtected(requests[index].path, by: literalPattern) { sink += 1 }
        }
        let globTimes = timeBatched(caseCount: requests.count) { index in
            if pathIsProtected(requests[index].path, by: globPattern) { sink += 1 }
        }
        return [
            describe("expression evaluation per matched rule (applies + evaluation, primary path)", evaluationTimes),
            describeBatched("empty-closure baseline", baselineTimes),
            describeBatched("CELEvaluationContext construction (batch minus baseline)", contextTimes, subtracting: baselineTimes),
            describeBatched("pathIsProtected literal prefix (batch minus baseline)", literalTimes, subtracting: baselineTimes),
            describeBatched("pathIsProtected glob (batch minus baseline)", globTimes, subtracting: baselineTimes),
            "breakdown sink \(sink)",
        ]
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

    // The cache gate runs for every allowed event. Both sides run over the
    // same translated rules and the same sampled processes.
    @Test("times the CEL responsible read gate against the FAARule responsible check")
    func timesResponsibleReadGate() {
        let faaRules = FAARuleTranslationEquivalenceTests.rules
        let deciding = CELDecidingPolicy(CELPolicySources(
            builtinRules: [],
            managedRules: [],
            managedCELRules: [],
            userRules: faaRules,
            userCELRules: []
        ))
        let processes = Self.requestSample().map(\.subject.process)
        let celProcesses = processes.map { CELProcessFacts(path: $0.processPath, teamID: $0.teamID, signingID: $0.signingID) }
        var sink = 0

        let baselineTimes = Self.timeBatched(caseCount: processes.count) { index in
            sink &+= index
        }
        let faaTimes = Self.timeBatched(caseCount: processes.count) { index in
            let process = processes[index]
            if faaRules.contains(where: { $0.checksResponsibleProcess(of: process) }) { sink += 1 }
        }
        let celTimes = Self.timeBatched(caseCount: celProcesses.count) { index in
            if deciding.readsResponsible(for: celProcesses[index]) { sink += 1 }
        }

        print("BENCHMARK responsible gate over \(faaRules.count) rules, sink \(sink)")
        print("BENCHMARK \(Self.describeBatched("FAARule checksResponsibleProcess gate (batch minus baseline)", faaTimes, subtracting: baselineTimes))")
        print("BENCHMARK \(Self.describeBatched("CELDecidingPolicy.readsResponsible gate (batch minus baseline)", celTimes, subtracting: baselineTimes))")
        #expect(celTimes.count == Self.batchSampleCount)
    }
}
