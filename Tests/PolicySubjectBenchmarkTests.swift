import Darwin
import Foundation
import Testing

// The malloc logger is a C function pointer, so the counter is global state.
// Only allocations on the measuring thread are counted, because other test
// suites run on other threads at the same time.
private typealias MallocLoggerFunction = @convention(c) (UInt32, UInt, UInt, UInt, UInt, UInt32) -> Void
private let mallocLogTypeAllocate: UInt32 = 2
// libmalloc calls the logger two times for one malloc: once in the default
// zone wrapper and once in the zone that serves it. The self-test pins this.
private let loggerCallsPerAllocation = 2
private var countedThread: pthread_t?
private var countedAllocations = 0

private let countingMallocLogger: MallocLoggerFunction = { type, _, _, _, _, _ in
    guard let thread = countedThread, pthread_equal(pthread_self(), thread) != 0 else { return }
    if type & mallocLogTypeAllocate != 0 { countedAllocations += 1 }
}

@Suite("Policy subject and decision benchmark", .tags(.benchmark), .serialized)
struct PolicySubjectBenchmarkTests {
    private static let eventCount = 20_000
    private static let warmUpCount = 2_000
    private static let chainCount = 125
    private static let chainLength = 8
    private static let percentile99 = 0.99
    private static let nanosecondsPerSecond = 1_000_000_000.0
    private static let attosecondsPerNanosecond = 1_000_000_000.0
    private static let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)

    private static let benchPath = "/bench/protected"
    private static let safariHistoryPath = "/Users/alice/Library/Safari/History.db"
    private static let safariRuleID = UUID(uuidString: "A1B2C3D4-0001-0001-0001-000000000001")!
    private static let safariPath = "/Applications/Safari.app/Contents/MacOS/Safari"
    private static let networkingPath = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"

    private enum BenchmarkCase: String, CaseIterable {
        case processLevelRule = "(a) process-level rule, no responsible read"
        case safariRuleWebKitHelper = "(b) Safari rule, WebKit helper"
        case slowPathAncestorRule = "(c) slow-path rule that reads ancestors"
    }

    private struct Measurement {
        let meanNanoseconds: Double
        let p99Nanoseconds: Double
        let allocationsPerEvent: Double
    }

    // MARK: Process tree

    // launchd and 125 chains of 8 records give 1001 records. The last record
    // of a chain has 8 ancestors.
    private static func filledProcessTree() -> ProcessTree {
        let tree = ProcessTree()
        let launchd = ProcessIdentity(pid: 1, pidVersion: 1)
        tree.insert(record(launchd, parent: ProcessIdentity(pid: 0, pidVersion: 0), path: "/sbin/launchd", signingID: "com.apple.xpc.launchd"))
        for chain in 0..<chainCount {
            var parent = launchd
            for position in 1...chainLength {
                let identity = ProcessIdentity(pid: pid_t(1_000 + chain * chainLength + position), pidVersion: 1)
                let isSafari = position == chainLength - 1
                let path = isSafari ? safariPath : "/usr/bin/tool\(position)"
                let signingID = isSafari ? "com.apple.Safari" : "com.example.tool\(position)"
                tree.insert(record(identity, parent: parent, path: path, signingID: signingID))
                parent = identity
            }
        }
        return tree
    }

    private static func record(_ identity: ProcessIdentity, parent: ProcessIdentity, path: String, signingID: String) -> ProcessRecord {
        ProcessRecord(identity: identity, parentIdentity: parent, path: path, teamID: appleTeamID, signingID: signingID, uid: 501, gid: 20)
    }

    // The leaf of a chain is the process; its parent is Safari, the responsible process.
    private static func leafIdentity(chain: Int) -> ProcessIdentity {
        ProcessIdentity(pid: pid_t(1_000 + chain * chainLength + chainLength), pidVersion: 1)
    }

    private static func safariIdentity(chain: Int) -> ProcessIdentity {
        ProcessIdentity(pid: pid_t(1_000 + chain * chainLength + chainLength - 1), pidVersion: 1)
    }

    // MARK: Policy and events

    private static func definition(path: String, evaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "Benchmark rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: path,
            appliesCondition: nil,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    private static func policy(for benchmarkCase: BenchmarkCase) throws -> EnforcedPolicy {
        let rule: CELRuleDefinition
        switch benchmarkCase {
        case .processLevelRule:
            rule = definition(path: benchPath, evaluation: #"process.signature in ["apple:com.example.tool8"] ? ALLOW : DENY"#)
        case .safariRuleWebKitHelper:
            rule = try #require(builtInPresetCatalog.flatMap(\.rules).first { $0.id == safariRuleID })
        case .slowPathAncestorRule:
            rule = definition(path: benchPath, evaluation: #"process.ancestors.exists(ancestor, ancestor.path == "/sbin/launchd") ? ALLOW : DENY"#)
        }
        return EnforcedPolicy(CELDecidingPolicy(CELPolicySources(builtinRules: [], managedRules: [], userRules: [rule])))
    }

    private static func event(for benchmarkCase: BenchmarkCase, chain: Int) -> FileAuthEvent {
        let isWebKit = benchmarkCase == .safariRuleWebKitHelper
        return FileAuthEvent(
            correlationID: UUID(),
            operation: .open,
            accessKind: .read,
            path: isWebKit ? safariHistoryPath : "\(benchPath)/file",
            secondaryPath: nil,
            movedEntryKind: .noDirectory,
            processIdentity: leafIdentity(chain: chain),
            responsibleIdentity: safariIdentity(chain: chain),
            processID: leafIdentity(chain: chain).pid,
            parentPID: safariIdentity(chain: chain).pid,
            parentPIDVersion: 1,
            processPath: isWebKit ? networkingPath : "/usr/bin/tool8",
            teamID: appleTeamID,
            signingID: isWebKit ? "com.apple.WebKit.Networking" : "com.example.tool8",
            uid: 501,
            gid: 20,
            ttyPath: nil,
            deadline: 0,
            respond: { _, _ in }
        )
    }

    // MARK: Code under measurement

    // The steps that FileAuthPipeline runs before the response, without the
    // event-log ancestry lookup, which this change does not touch.
    private static func decide(
        _ event: FileAuthEvent,
        benchmarkCase: BenchmarkCase,
        factory: PolicySubjectFactory,
        policy: EnforcedPolicy
    ) -> PolicyDecision {
        let subject = factory.policySubject(for: event)
        return PolicyDecider.decide(
            PolicyQuery(event: event, subject: subject, allowCacheScope: .notCached),
            policy: policy,
            allowlist: [],
            ancestorAllowlist: []
        ).decision
    }

    // MARK: Measurement

    private static func nanoseconds(of duration: Duration) -> Double {
        Double(duration.components.seconds) * nanosecondsPerSecond + Double(duration.components.attoseconds) / attosecondsPerNanosecond
    }

    private static func percentile(_ values: [Double]) -> Double {
        let sorted = values.sorted()
        return sorted[min(sorted.count - 1, Int(Double(sorted.count) * percentile99))]
    }

    private static func installAllocationCounter() throws {
        let loggerAddress = try #require(dlsym(rtldDefault, "malloc_logger"))
        countedAllocations = 0
        countedThread = pthread_self()
        loggerAddress.assumingMemoryBound(to: MallocLoggerFunction?.self).pointee = countingMallocLogger
    }

    private static func removeAllocationCounter() throws {
        let loggerAddress = try #require(dlsym(rtldDefault, "malloc_logger"))
        loggerAddress.assumingMemoryBound(to: MallocLoggerFunction?.self).pointee = nil
        countedThread = nil
    }

    private static func measure(_ call: (Int) -> Void) throws -> Measurement {
        for index in 0..<warmUpCount { call(index) }
        let clock = ContinuousClock()
        let baseline = (0..<eventCount).map { _ in nanoseconds(of: clock.measure {}) }
        let baselineMean = baseline.reduce(0, +) / Double(baseline.count)
        let times = (0..<eventCount).map { index in nanoseconds(of: clock.measure { call(index) }) - baselineMean }

        try installAllocationCounter()
        for index in 0..<eventCount { call(index) }
        let allocations = countedAllocations
        try removeAllocationCounter()

        return Measurement(
            meanNanoseconds: times.reduce(0, +) / Double(times.count),
            p99Nanoseconds: percentile(times),
            allocationsPerEvent: Double(allocations) / Double(loggerCallsPerAllocation) / Double(eventCount)
        )
    }

    @Test("the allocation counter counts each malloc on this thread")
    func allocationCounterCountsMallocs() throws {
        let blocks = UnsafeMutablePointer<UnsafeMutableRawPointer?>.allocate(capacity: 100)
        defer { blocks.deallocate() }
        try Self.installAllocationCounter()
        for index in 0..<100 { blocks[index] = malloc(16) }
        let allocations = countedAllocations / loggerCallsPerAllocation
        try Self.removeAllocationCounter()
        for index in 0..<100 { free(blocks[index]) }

        #expect(allocations == 100)
    }

    @Test("times the policy subject and the decision per event with a real process tree")
    func timesSubjectAndDecision() throws {
        let tree = Self.filledProcessTree()
        let factory = PolicySubjectFactory(processTree: tree)
        print("BENCHMARK subject records \(tree.allRecords().count), ancestors of a leaf \(tree.ancestors(of: Self.leafIdentity(chain: 0)).count)")
        for benchmarkCase in BenchmarkCase.allCases {
            let policy = try Self.policy(for: benchmarkCase)
            let events = (0..<Self.chainCount).map { Self.event(for: benchmarkCase, chain: $0) }
            var allowCount = 0
            let measurement = try Self.measure { index in
                let decision = Self.decide(events[index % events.count], benchmarkCase: benchmarkCase, factory: factory, policy: policy)
                if decision.isAllowed { allowCount += 1 }
            }
            print("BENCHMARK subject \(benchmarkCase.rawValue): mean \(Int(measurement.meanNanoseconds)) ns/event, p99 \(Int(measurement.p99Nanoseconds)) ns/event, \(measurement.allocationsPerEvent) allocations/event, allows \(allowCount)")
            #expect(allowCount > 0)
        }
    }
}
