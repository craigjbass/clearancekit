//
//  PathMuteControllerTests.swift
//  clearancekitTests
//

import Testing
import Foundation
import EndpointSecurity

@Suite("PathMuteController")
struct PathMuteControllerTests {
    private let policyEvents = MutedEventTypes.policyFileEvents
    private let namespaceEvents = MutedEventTypes.namespaceChanges
    private let deferredScheduler = FakeDeferredScheduler()
    private let clock = FakeClock()
    private let completesLater: UInt64 = 1_000

    private func makeController(
        listings: [String: DirectoryListing],
        permanentSelection: MuteSelection = [:],
        permanentPatterns: [String] = []
    ) -> (FakeEndpointSecurityAPI, FakeFileSystem, PathMuteController) {
        let api = FakeEndpointSecurityAPI()
        let fileSystem = FakeFileSystem(listings: listings)
        let controller = PathMuteController(
            esAPI: api,
            permanentSelection: permanentSelection,
            permanentPatterns: permanentPatterns,
            listDirectory: fileSystem.list,
            scheduleRefresh: { refresh in refresh() },
            scheduleDeferredRefresh: deferredScheduler.schedule,
            currentTime: clock.read
        )
        return (api, fileSystem, controller)
    }

    @Test("start mutes each expansion and watches the wildcard directory for namespace changes only")
    func startMutesExpansionsAndWatchesWildcardDirectory() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice", "bob"])])

        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])

        #expect(api.mutedEvents(prefix: "/Users/alice/Library/Mail") == policyEvents)
        #expect(api.mutedEvents(prefix: "/Users/bob/Library/Mail") == policyEvents)
        #expect(api.mutedEvents(literal: "/Users/alice/Library") == policyEvents)
        #expect(api.mutedEvents(literal: "/Users/alice") == policyEvents)
        #expect(api.mutedEvents(prefix: "/Users") == namespaceEvents)
    }

    @Test("the unexpanded pattern is muted while the directories are listed")
    func unexpandedPatternIsMutedWhileListing() {
        let (api, fileSystem, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        var eventsMutedOnUsersDuringListing: Set<es_event_type_t> = []
        fileSystem.onList = { _ in eventsMutedOnUsersDuringListing = api.mutedEvents(prefix: "/Users") }

        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])

        #expect(eventsMutedOnUsersDuringListing == policyEvents)
    }

    @Test("a new entry in the wildcard directory mutes its expansion")
    func newEntryMutesItsExpansion() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])

        let outcome = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)

        #expect(outcome == .expansionsAdded)
        #expect(api.mutedEvents(prefix: "/Users/carol/Library/Mail") == policyEvents)
    }

    @Test("a change that adds no new expansion makes no ES call")
    func changeWithoutNewExpansionMakesNoCall() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        let callCountBefore = api.calls.count

        let outcome = controller.recordNamespaceChange(at: "/Users/alice/Documents/report.txt", completesBy: completesLater)

        #expect(outcome == .expansionsUnchanged)
        #expect(api.calls.count == callCountBefore)
    }

    @Test("refresh keeps an expansion recorded while the directories are listed")
    func refreshKeepsExpansionRecordedDuringListing() {
        let (api, fileSystem, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        fileSystem.onList = { _ in
            fileSystem.onList = nil
            _ = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)
        }

        controller.refreshExpansions()

        #expect(api.mutedEvents(prefix: "/Users/carol/Library/Mail") == policyEvents)
    }

    @Test("refresh removes an expansion whose operation completed before the listing and that the listing does not confirm")
    func refreshRemovesUnconfirmedEarlierExpansion() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        _ = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)
        clock.now = completesLater + 1

        controller.refreshExpansions()

        #expect(api.mutedEvents(prefix: "/Users/carol/Library/Mail").isEmpty)
        #expect(api.mutedEvents(prefix: "/Users/alice/Library/Mail") == policyEvents)
    }

    @Test("refresh is discarded when the policy changes while the directories are listed")
    func refreshDiscardedWhenPolicyChangesDuringListing() {
        let (api, fileSystem, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        fileSystem.onList = { _ in
            fileSystem.onList = nil
            controller.updatePolicy(patterns: ["/opt/secret"])
        }

        controller.refreshExpansions()

        #expect(api.mutedEvents(prefix: "/Users/alice/Library/Mail").isEmpty)
        #expect(api.mutedEvents(prefix: "/opt/secret") == policyEvents)
    }

    @Test("every unmute follows every mute in one change")
    func unmutesFollowMutes() {
        let (api, _, controller) = makeController(listings: [:])
        controller.start(client: api.client, patterns: ["/opt/old"])
        api.calls.removeAll()

        controller.updatePolicy(patterns: ["/opt/new"])

        let lastMuteIndex = api.calls.lastIndex { $0.action == .mute }
        let firstUnmuteIndex = api.calls.firstIndex { $0.action == .unmute }
        #expect(lastMuteIndex != nil)
        #expect(firstUnmuteIndex != nil)
        #expect(lastMuteIndex! < firstUnmuteIndex!)
        #expect(api.mutedEvents(prefix: "/opt/old").isEmpty)
    }

    @Test("updatePolicy mutes a CEL applies path")
    func updatePolicyMutesCELAppliesPath() {
        let celOnly = CELDecidingPolicy(sources(userCELRules: [celDefinition(appliesPath: "/opt/cel-only", evaluation: "DENY")]))
        let faaOnly = CELDecidingPolicy(sources(userRules: [FAARule(protectedPathPrefix: "/opt/cel-only")]))
        let (celAPI, _, celController) = makeController(listings: [:])
        let (faaAPI, _, faaController) = makeController(listings: [:])
        celController.start(client: celAPI.client, patterns: [])
        faaController.start(client: faaAPI.client, patterns: [])

        celController.updatePolicy(patterns: EnforcedPolicy.make(celOnly, legacyRules: [], setting: .decides).mutePatterns)
        faaController.updatePolicy(patterns: EnforcedPolicy.make(faaOnly, legacyRules: [], setting: .decides).mutePatterns)

        #expect(celAPI.mutedEvents(prefix: "/opt/cel-only") == policyEvents)
        #expect(celAPI.muted == faaAPI.muted)
    }

    @Test("the CEL engine mute set covers CEL applies paths and deny-all paths, and the current engine mute set covers FAARule paths only")
    func muteSetFollowsEnforcedPolicy() {
        let protectedRule = FAARule(protectedPathPrefix: "/opt/protected")
        let decidingPolicy = CELDecidingPolicy(sources(
            managedCELRules: [celDefinition(appliesPath: "", evaluation: "DENY")],
            userRules: [protectedRule],
            userCELRules: [
                celDefinition(appliesPath: "/opt/cel-only", evaluation: "DENY"),
                celDefinition(appliesPath: "/opt/broken", evaluation: "DENY +"),
            ]
        ))
        let (celAPI, _, celController) = makeController(listings: [:])
        let (currentAPI, _, currentController) = makeController(listings: [:])

        celController.start(client: celAPI.client, patterns: EnforcedPolicy.make(decidingPolicy, legacyRules: [protectedRule], setting: .decides).mutePatterns)
        currentController.start(client: currentAPI.client, patterns: EnforcedPolicy.make(decidingPolicy, legacyRules: [protectedRule], setting: .doesNotDecide).mutePatterns)

        #expect(Set(celAPI.muted.keys) == [
            MuteTarget(path: "/", kind: .literal),
            MuteTarget(path: "/opt", kind: .literal),
            MuteTarget(path: "/opt/protected", kind: .prefix),
            MuteTarget(path: "/opt/cel-only", kind: .prefix),
            MuteTarget(path: "/opt/broken", kind: .prefix),
        ])
        #expect(celAPI.mutedEvents(prefix: "/opt/cel-only") == policyEvents)
        #expect(celAPI.mutedEvents(prefix: "/opt/broken") == policyEvents)
        #expect(Set(currentAPI.muted.keys) == [
            MuteTarget(path: "/", kind: .literal),
            MuteTarget(path: "/opt", kind: .literal),
            MuteTarget(path: "/opt/protected", kind: .prefix),
        ])
        #expect(currentAPI.mutedEvents(prefix: "/opt/protected") == policyEvents)
    }

    private func sources(
        managedCELRules: [CELRuleDefinition] = [],
        userRules: [FAARule] = [],
        userCELRules: [CELRuleDefinition] = []
    ) -> CELPolicySources {
        CELPolicySources(builtinRules: [], managedRules: managedCELRules, userRules: userRules.map(FAARuleTranslator.definition(for:)) + userCELRules)
    }

    private func celDefinition(appliesPath: String, evaluation: String) -> CELRuleDefinition {
        CELRuleDefinition(
            id: UUID(),
            title: "A CEL rule",
            ruleDescription: "",
            mitreTechniqueIDs: [],
            appliesPath: appliesPath,
            appliesCondition: nil,
            evaluation: evaluation,
            authorizationSessionDuration: CELRuleDefinition.defaultAuthorizationSessionDuration,
            tests: []
        )
    }

    @Test("ending discovery keeps the namespace watch on the same directory")
    func endingDiscoveryKeepsNamespaceWatch() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])

        controller.setDiscoveryPaths(["/Users"])
        let eventsDuringDiscovery = api.mutedEvents(prefix: "/Users")
        controller.setDiscoveryPaths([])

        #expect(eventsDuringDiscovery == policyEvents)
        #expect(api.mutedEvents(prefix: "/Users") == namespaceEvents)
    }

    @Test("permanent selection stays muted when the policy is removed")
    func permanentSelectionStaysMuted() {
        let processExecution = MutedEventTypes.processExecution
        let root = MuteTarget(path: "/", kind: .prefix)
        let (api, _, controller) = makeController(listings: [:], permanentSelection: [root: processExecution])
        controller.start(client: api.client, patterns: ["/"])
        #expect(api.mutedEvents(prefix: "/") == processExecution.union(policyEvents))

        controller.updatePolicy(patterns: [])

        #expect(api.mutedEvents(prefix: "/") == processExecution)
    }
}

extension PathMuteControllerTests {
    private func makePermanentScopeController(users: [String]) -> (FakeEndpointSecurityAPI, PathMuteController) {
        let (api, _, controller) = makeController(
            listings: ["/Users": .entries(users)],
            permanentSelection: PermanentMuteScope.selection,
            permanentPatterns: PermanentMuteScope.patterns
        )
        return (api, controller)
    }

    @Test("the permanent scope mutes /Applications and the Applications folder of each user with no policy")
    func permanentScopeMutesBundleFolders() {
        let (api, controller) = makePermanentScopeController(users: ["alice"])

        controller.start(client: api.client, patterns: [])

        #expect(api.mutedEvents(prefix: "/Applications") == policyEvents)
        #expect(api.mutedEvents(prefix: "/Users/alice/Applications") == policyEvents)
        #expect(api.mutedEvents(prefix: "/") == MutedEventTypes.processExecution)
        #expect(api.mutedEvents(prefix: PermanentMuteScope.xprotectPath) == MutedEventTypes.xprotectEvents)
    }

    @Test("a user folder created after start mutes its Applications folder")
    func userFolderCreatedAfterStartMutesItsApplicationsFolder() {
        let (api, controller) = makePermanentScopeController(users: ["alice"])
        controller.start(client: api.client, patterns: [])

        let outcome = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)

        #expect(outcome == .expansionsAdded)
        #expect(api.mutedEvents(prefix: "/Users/carol/Applications") == policyEvents)
    }

    @Test("a refresh after a user folder is created keeps its Applications folder muted")
    func refreshAfterUserFolderCreatedKeepsApplicationsFolderMuted() {
        let (api, fileSystem, controller) = makeController(
            listings: ["/Users": .entries(["alice"])],
            permanentSelection: PermanentMuteScope.selection,
            permanentPatterns: PermanentMuteScope.patterns
        )
        controller.start(client: api.client, patterns: [])
        fileSystem.listings["/Users"] = .entries(["alice", "carol"])

        controller.updatePolicy(patterns: [])

        #expect(api.mutedEvents(prefix: "/Users/carol/Applications") == policyEvents)
        #expect(api.mutedEvents(prefix: "/Users/alice/Applications") == policyEvents)
    }
}


extension PathMuteControllerTests {
    @Test("refresh keeps an expansion whose operation can still complete after the listing starts")
    func refreshKeepsExpansionOfOperationNotYetComplete() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        _ = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)
        clock.now = completesLater - 1

        controller.refreshExpansions()

        #expect(api.mutedEvents(prefix: "/Users/carol/Library/Mail") == policyEvents)
    }

    @Test("refresh that keeps an expansion schedules another deferred refresh")
    func refreshKeepingExpansionSchedulesAnotherRefresh() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        _ = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)
        clock.now = completesLater - 1

        controller.refreshExpansions()

        #expect(deferredScheduler.scheduled.count == 1)
    }

    @Test("a second change for a recorded entry keeps the expansion until the later operation completes")
    func secondChangeExtendsRecordedExpansion() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        _ = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)
        let outcome = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater * 2)
        clock.now = completesLater + 1

        controller.refreshExpansions()

        #expect(outcome == .expansionsUnchanged)
        #expect(api.mutedEvents(prefix: "/Users/carol/Library/Mail") == policyEvents)
    }

    @Test("a missing directory above the wildcard keeps its literal parents muted")
    func missingDirectoryAboveWildcardKeepsLiteralParents() {
        let (api, _, controller) = makeController(listings: [:])

        controller.start(client: api.client, patterns: ["/a/b/*/c"])

        #expect(api.mutedEvents(literal: "/a") == policyEvents)
        #expect(api.mutedEvents(literal: "/") == policyEvents)
        #expect(api.mutedEvents(prefix: "/a/b") == namespaceEvents)
    }
}

extension PathMuteControllerTests {
    @Test("deferred refresh requests made before the refresh runs schedule one refresh")
    func deferredRefreshRequestsCoalesce() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])

        controller.requestDeferredRefresh()
        controller.requestDeferredRefresh()

        #expect(deferredScheduler.scheduled.count == 1)
    }

    @Test("a deferred refresh narrows recorded expansions to the listing")
    func deferredRefreshNarrowsRecordedExpansions() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        _ = controller.recordNamespaceChange(at: "/Users/carol", completesBy: completesLater)
        controller.requestDeferredRefresh()
        clock.now = completesLater + 1

        deferredScheduler.runAll()

        #expect(api.mutedEvents(prefix: "/Users/carol/Library/Mail").isEmpty)
    }

    @Test("a request made after a deferred refresh starts schedules another refresh")
    func requestAfterDeferredRefreshStartsSchedulesAnother() {
        let (api, _, controller) = makeController(listings: ["/Users": .entries(["alice"])])
        controller.start(client: api.client, patterns: ["/Users/*/Library/Mail"])
        controller.requestDeferredRefresh()
        deferredScheduler.runAll()

        controller.requestDeferredRefresh()

        #expect(deferredScheduler.scheduled.count == 1)
    }
}

// MARK: - Failed ES calls

@Suite("PathMuteController failed ES calls")
struct PathMuteControllerFailedCallTests {
    private let policyEvents = MutedEventTypes.policyFileEvents

    private func makeController(api: FakeEndpointSecurityAPI) -> PathMuteController {
        PathMuteController(
            esAPI: api,
            permanentSelection: [:],
            permanentPatterns: [],
            listDirectory: { _ in .missing },
            scheduleRefresh: { refresh in refresh() },
            scheduleDeferredRefresh: { _ in },
            currentTime: { 0 }
        )
    }

    @Test("a mute that failed is tried again on the next policy update")
    func failedMuteIsTriedAgain() {
        let api = FakeEndpointSecurityAPI()
        let controller = makeController(api: api)
        let patterns = ["/Users/alice/.ssh"]
        api.pathsThatFailToMute = ["/Users/alice/.ssh"]
        controller.start(client: api.client, patterns: patterns)
        api.pathsThatFailToMute = []

        controller.updatePolicy(patterns: patterns)

        #expect(api.mutedEvents(prefix: "/Users/alice/.ssh") == policyEvents)
    }

    @Test("an unmute that failed is tried again on the next policy update")
    func failedUnmuteIsTriedAgain() {
        let api = FakeEndpointSecurityAPI()
        let controller = makeController(api: api)
        controller.start(client: api.client, patterns: ["/Users/alice/.ssh"])
        api.pathsThatFailToUnmute = ["/Users/alice/.ssh"]
        controller.updatePolicy(patterns: [])
        api.pathsThatFailToUnmute = []

        controller.updatePolicy(patterns: [])

        #expect(api.mutedEvents(prefix: "/Users/alice/.ssh") == [])
    }
}

// MARK: - muteSelection

@Suite("expandedMuteSelection")
struct ExpandedMuteSelectionTests {
    @Test("rules share parent targets")
    func rulesShareParentTargets() {
        let listings: [String: DirectoryListing] = ["/Users": .entries(["alice"])]
        let rules = [
            FAARule(protectedPathPrefix: "/Users/*/Library/Mail"),
            FAARule(protectedPathPrefix: "/Users/*/.ssh"),
        ]
        let policyEvents = MutedEventTypes.policyFileEvents

        let selection = expandedMuteSelection(for: rules.map(\.protectedPathPrefix)) { listings[$0] ?? .missing }

        #expect(selection == [
            MuteTarget(path: "/Users/alice/Library/Mail", kind: .prefix): policyEvents,
            MuteTarget(path: "/Users/alice/.ssh", kind: .prefix): policyEvents,
            MuteTarget(path: "/Users/alice/Library", kind: .literal): policyEvents,
            MuteTarget(path: "/Users/alice", kind: .literal): policyEvents,
            MuteTarget(path: "/Users", kind: .literal): policyEvents,
            MuteTarget(path: "/", kind: .literal): policyEvents,
            MuteTarget(path: "/Users", kind: .prefix): MutedEventTypes.namespaceChanges,
        ])
    }

    @Test("a pattern with no expansion keeps the literal parents of its wildcard directory")
    func noExpansionKeepsLiteralParentsOfWildcardDirectory() {
        let policyEvents = MutedEventTypes.policyFileEvents

        let selection = expandedMuteSelection(for: ["/a/b/*/c"]) { _ in .missing }

        #expect(selection == [
            MuteTarget(path: "/a", kind: .literal): policyEvents,
            MuteTarget(path: "/", kind: .literal): policyEvents,
            MuteTarget(path: "/a/b", kind: .prefix): MutedEventTypes.namespaceChanges,
        ])
    }

    @Test("double star pattern keeps the prefix mute up to the double star")
    func doubleStarKeepsPrefix() {
        let selection = expandedMuteSelection(for: ["/a/**/file.txt"]) { _ in .missing }

        #expect(selection == [
            MuteTarget(path: "/a", kind: .prefix): MutedEventTypes.policyFileEvents,
            MuteTarget(path: "/", kind: .literal): MutedEventTypes.policyFileEvents,
        ])
    }
}

// MARK: - Fakes

private final class FakeClock {
    var now: UInt64 = 0

    func read() -> UInt64 { now }
}

private final class FakeDeferredScheduler {
    private(set) var scheduled: [() -> Void] = []

    func schedule(_ refresh: @escaping () -> Void) {
        scheduled.append(refresh)
    }

    func runAll() {
        let pending = scheduled
        scheduled.removeAll()
        pending.forEach { $0() }
    }
}

private final class FakeFileSystem {
    var listings: [String: DirectoryListing]
    var onList: ((String) -> Void)?

    init(listings: [String: DirectoryListing]) {
        self.listings = listings
    }

    func list(_ directory: String) -> DirectoryListing {
        onList?(directory)
        return listings[directory] ?? .missing
    }
}

private final class FakeEndpointSecurityAPI: EndpointSecurityAPI {
    enum Action { case mute, unmute }

    struct Call {
        let action: Action
        let target: MuteTarget
        let events: Set<es_event_type_t>
    }

    private static let fakeClientStorage = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
    var client: OpaquePointer { OpaquePointer(Self.fakeClientStorage) }

    var calls: [Call] = []
    var pathsThatFailToMute: Set<String> = []
    var pathsThatFailToUnmute: Set<String> = []
    private(set) var muted: MuteSelection = [:]

    func mutedEvents(prefix path: String) -> Set<es_event_type_t> {
        muted[MuteTarget(path: path, kind: .prefix)] ?? []
    }

    func mutedEvents(literal path: String) -> Set<es_event_type_t> {
        muted[MuteTarget(path: path, kind: .literal)] ?? []
    }

    func mutePathEvents(_ client: OpaquePointer, _ path: String, _ type: es_mute_path_type_t, _ events: [es_event_type_t]) -> es_return_t {
        let target = MuteTarget(path: path, kind: muteTargetKind(of: type))
        calls.append(Call(action: .mute, target: target, events: Set(events)))
        guard !pathsThatFailToMute.contains(path) else { return ES_RETURN_ERROR }
        muted[target, default: []].formUnion(events)
        return ES_RETURN_SUCCESS
    }

    func unmutePathEvents(_ client: OpaquePointer, _ path: String, _ type: es_mute_path_type_t, _ events: [es_event_type_t]) -> es_return_t {
        let target = MuteTarget(path: path, kind: muteTargetKind(of: type))
        calls.append(Call(action: .unmute, target: target, events: Set(events)))
        guard !pathsThatFailToUnmute.contains(path) else { return ES_RETURN_ERROR }
        let remaining = muted[target, default: []].subtracting(events)
        muted[target] = remaining.isEmpty ? nil : remaining
        return ES_RETURN_SUCCESS
    }

    private func muteTargetKind(of type: es_mute_path_type_t) -> MuteTargetKind {
        switch type {
        case ES_MUTE_PATH_TYPE_TARGET_PREFIX: return .prefix
        case ES_MUTE_PATH_TYPE_TARGET_LITERAL: return .literal
        default: fatalError("Unexpected mute path type \(type)")
        }
    }

    // MARK: Unused in path mute tests

    func newClient(handler: @escaping MessageHandler) -> (OpaquePointer?, es_new_client_result_t) { (client, ES_NEW_CLIENT_RESULT_SUCCESS) }
    func deleteClient(_ client: OpaquePointer) {}
    func subscribe(_ client: OpaquePointer, to events: [es_event_type_t]) -> es_return_t { ES_RETURN_SUCCESS }
    func respondAuthResult(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ result: es_auth_result_t, _ cacheable: Bool) -> es_respond_result_t { ES_RESPOND_RESULT_SUCCESS }
    func respondFlagsResult(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ authorizedFlags: UInt32, _ cacheable: Bool) -> es_respond_result_t { ES_RESPOND_RESULT_SUCCESS }
    func retainMessage(_ message: UnsafePointer<es_message_t>) {}
    func releaseMessage(_ message: UnsafePointer<es_message_t>) {}
    func mutePath(_ client: OpaquePointer, _ path: String, _ type: es_mute_path_type_t) {}
    func unmutePath(_ client: OpaquePointer, _ path: String, _ type: es_mute_path_type_t) {}
    func unmuteAllTargetPaths(_ client: OpaquePointer) {}
    func invertMuting(_ client: OpaquePointer, _ type: es_mute_inversion_type_t) {}
    func clearCache(_ client: OpaquePointer) -> es_clear_cache_result_t { ES_CLEAR_CACHE_RESULT_SUCCESS }
}
