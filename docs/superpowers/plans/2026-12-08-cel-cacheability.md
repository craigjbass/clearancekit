# CEL Cacheability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Send `cache: true` to Endpoint Security for a CEL rule allow (or CEL `noRuleApplies`) on an open or a readdir when the evaluation read only stable inputs, and show the effect and a per-rule hint in the app.

**Architecture:** `CELEvaluationContext` records `CELInputVolatility` at the IR nodes the interpreter evaluates. `CELPolicy.decide(_:cacheScope:)` turns one evaluation (two for an open) into a `CELCacheableDecision`. `PolicyDecider` returns a `PolicyOutcome` that carries the `CELDecisionCacheability`. `FileAuthPipeline` applies the event gates (open/readdir only, bundle scope, WebKit, audit `.logged`) and sends the allow through `PolicyGeneration.respondAllow`, which also refuses the cache flag while an `es_clear_cache` is pending or has failed. `ESCacheClearer` retries a failed clear.

**Tech Stack:** Swift, EndpointSecurity, NSXPC (`NSSecureCoding` snapshot), SwiftUI, Swift Testing. No third-party dependency.

**Spec:** `docs/superpowers/specs/2026-12-08-cel-cacheability-design.md`. Issue #204 (tracking #208). Read the "As built" notes in `docs/superpowers/plans/2026-12-07-cel-rule-model.md` before you start.

## Global Constraints

- `Shared/CEL/` is pure Swift: no I/O, no `EndpointSecurity`, `AppKit`, `SwiftUI`, `SQLite`, `os`.
- IR walks are iterative. Volatility is set only at nodes the interpreter evaluates: an untaken branch, a short-circuited operand or a loop body that does not run sets nothing.
- No `fatalError`, `precondition`, force-unwrap or unchecked arithmetic on any path that rule source, events or JSON reach.
- Only `AUTH_OPEN` and `AUTH_READDIR` are ever answered with `cache: true` (`ESMessage.h`: every other subscribed AUTH event "does not support caching"). An open allow still responds `UInt32.max`.
- Never cached: denies, `REQUIRE_AUTHORIZATION`, failed decisions, authorized-session allows, secondary-path and subtree events, every decision of the old engine (`.currentEngine`), every event inside bundle-protection scope, every slow-path event with a bundle decision.
- An open allow is cached only when the requested access **and** the other access both give `allow` or `noRuleApplies` with `.stableOnly`. A readdir needs only its READ result.
- `AuditLogAllowDecisions.logged` turns off caching of rule-decided allows. A change of the setting calls `es_clear_cache`.
- A failed `es_clear_cache` turns off `cache: true` for every FAA event until a later clear succeeds. opfilter retries the clear.
- The WebKit gate (`anyRuleChecksResponsibleProcess`) applies to every cached allow. The global `aCELRuleReadsResponsible` switch applies only to the hot-path `globallyAllowed` and classification `noRuleApplies` allows (unchanged).
- `PolicyGeneration.respondAllow` stays the only way the FAA client sends `cache: true`. The policy snapshot is taken before the policy is read, on the hot path.
- Extra AUTH-path work is limited to: the volatility flag, the second evaluation for an open candidate, one bundle-path check, and one audit-setting read after every other gate passed.
- No new XPC selector. New `PipelineMetricsSnapshot` keys are always encoded and decoded only when present (missing → `0`), so mixed builds keep working.
- No migration and no write to a signed table.
- `XPCServer.applyPolicyToFilter` keeps `dispatchPrecondition(condition: .onQueue(serverQueue))`. `slowDispatchQueue` stays serial.
- Tests: Swift Testing (`@Suite`, `@Test`, `#expect`). Fakes are `Fake…`, private, nested in the test file. TDD: one failing assertion at a time. No `@testable import clearancekit`. Every test that starts a `FileAuthPipeline` calls `stop()`. Waits use at least the existing `responseTimeout` (10 s): CI is a slow 3-core runner.
- Test command: `xcodebuild test -scheme clearancekitTests -destination 'platform=macOS' -only-testing:clearancekitTests/<SuiteType>`.
- Code style: CLAUDE.md "Swift Conventions". Enums over booleans in new types. Comments and commit messages in the project writing style. UI copy is product copy.

## Review Focus

1. **A write open (`O_RDWR`) under `access == READ ? DENY : ALLOW`.** The requested WRITE allows; a cached `UInt32.max` would let a later read-only open skip the deny. Expected: not cacheable. Test in Task 2.
2. **A readdir under `access == WRITE ? DENY : ALLOW`.** A readdir is read-only, so the WRITE result does not matter. Expected: cacheable. Test in Task 2.
3. **A translated `enforceOnWriteOnly` FAARule on a read open.** The read gives `noRuleApplies`. Expected: cacheable for a process in `allowedSignatures`, not cacheable for a stranger (the WRITE evaluation denies). Test in Task 2.
4. **`REQUIRE_AUTHORIZATION` with an active Touch ID session.** The pipeline allows as `"authorized session"`. Expected: `cache == false`. Test in Task 3.
5. **Two clear failures in a row, and an older clear that succeeds after a newer one started.** Expected: one retry is scheduled, and caching stays off until the newest clear succeeds. Tests in Task 4.

---

### Task 1: Record volatile input reads in the evaluation context

**Files:**
- Create: `Shared/CEL/CELInputVolatility.swift`
- Modify: `Shared/CEL/CELEvaluationContext.swift`, `Shared/CEL/CELTreeInterpreter.swift:221` (`.loadAncestors` case of `evaluate(_:)`)
- Test: `Tests/CELTreeInterpreterTests.swift`

**Interfaces:**
- Produces:
  - `enum CELInputVolatility: Equatable, Sendable { case stableOnly, readsVolatileInput }` with `func combined(with other: CELInputVolatility) -> CELInputVolatility` (`.readsVolatileInput` wins).
  - `CELEvaluationContext.inputVolatility: CELInputVolatility` (`private(set)`, starts `.stableOnly`). `startRuleEvaluation()` does **not** reset it: one context collects every rule it evaluates.
  - `CELEvaluationContext.recordAncestorsLoad()`.

- [ ] **Step 1: Write failing tests** (use the existing `context(...)` helper in the suite; `inputVolatility` is read after `evaluate`)

```swift
@Test("a signature-only rule reads only stable inputs")
// "process.signature in [\"T:a\"] ? ALLOW : DENY" → .stableOnly
@Test("path, access, operation and process fields are stable inputs")
// "(path.startsWith(\"/p\") && access == READ && operation == \"open\" && process.path == \"/bin/x\" && process.team_id == \"T\" && process.signing_id == \"a\") ? ALLOW : DENY" → .stableOnly
@Test("a taken branch that reads responsible records a volatile read", arguments: ["responsible == null ? DENY : ALLOW", "responsible == null ? DENY : (responsible.team_id == \"T\" ? ALLOW : DENY)"])
// with and without a responsible process → .readsVolatileInput
@Test("a taken branch that reads process ancestors records a volatile read")
// "process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY", one ancestor → .readsVolatileInput
@Test("an exists over an empty ancestor list still records a volatile read")
// same source, ancestors [] → .readsVolatileInput (the list is loaded)
@Test("an untaken branch that reads responsible stays stable")
// "false ? (responsible == null ? DENY : ALLOW) : ALLOW" → .stableOnly
@Test("a short-circuited operand that reads responsible stays stable", arguments: ["(false && responsible == null) ? DENY : ALLOW", "(true || responsible == null) ? ALLOW : DENY"])
// → .stableOnly
@Test("startRuleEvaluation keeps a volatile read")
// evaluate "responsible == null ? DENY : ALLOW", call startRuleEvaluation() → .readsVolatileInput
```

- [ ] **Step 2: Run, expect FAIL** (`inputVolatility` not defined).
- [ ] **Step 3: Implement.** `loadResponsible()` sets `.readsVolatileInput` before its guard, so a null `responsible` also counts. `evaluate(_:)` calls `context.recordAncestorsLoad()` in the `.loadAncestors` case before it schedules the target. The type checker lowers every `.ancestors` read to `.loadAncestors` (`CELTypeChecker.swift:321`), so no other node needs it.
- [ ] **Step 4: Run, expect PASS.** Also run `CELPolicyTests`, `CELConformanceTests`, `CELFuzzTests`.
- [ ] **Step 5: Commit** `feat(cel): record reads of responsible and ancestors during an evaluation`

---

### Task 2: Cacheability of one CEL decision

**Files:**
- Create: `Shared/CEL/CELDecisionCacheability.swift`
- Modify: `Shared/CEL/CELPolicy.swift`, `opfilter/Filter/FileAuthTypes.swift` (`cachesAllowResponse` → `allowCacheScope`), `opfilter/Filter/PolicyDecider.swift`, `opfilter/Filter/FileAuthPipeline.swift` (call sites read `.decision`; `cachesAllowResponse` call site), `Tests/PolicyDeciderTests.swift` (`PolicyQuery` memberwise calls, `.decision`)
- Test: `Tests/CELPolicyTests.swift`, `Tests/CELDecisionCacheabilityTests.swift` (new), `Tests/CELDecidingEquivalenceTests.swift`, `Tests/PolicyDeciderTests.swift`, `Tests/FileAuthEventAllowCacheScopeTests.swift` (new)

**Interfaces:**
- Consumes: `CELInputVolatility`, `CELEvaluationContext.inputVolatility` (Task 1).
- Produces:
  - `enum CELAllowCacheScope: Equatable, Sendable { case notCached, requestedAccess, requestedAndOtherAccess }`
  - `enum CELDecisionCacheability: Equatable, Sendable { case cacheable, notCacheable }`
  - `struct CELPolicyEvaluation: Equatable, Sendable { let decision: CELPolicyDecision; let inputVolatility: CELInputVolatility }`
  - `struct CELCacheableDecision: Equatable, Sendable { let decision: CELPolicyDecision; let cacheability: CELDecisionCacheability }`
  - `CELPolicy.evaluate(_ request: CELPolicyRequest) -> CELPolicyEvaluation`. `decide(_:)` stays and returns `evaluate(request).decision`.
  - `CELPolicy.decide(_ request: CELPolicyRequest, cacheScope: CELAllowCacheScope) -> CELCacheableDecision`
  - `FileAuthEvent.allowCacheScope: CELAllowCacheScope` replaces `cachesAllowResponse`: `.open` → `.requestedAndOtherAccess`, `.readdir` → `.requestedAccess`, every other operation → `.notCached`. The comment cites `ESMessage.h` (only these two subscribed AUTH events support caching) and `ESClient.h` (`es_respond_flags_result` caches the authorized flags and denies a later hit with other flags).
  - `PolicyQuery.allowCacheScope: CELAllowCacheScope`, set from the event in `init(event:subject:)`.
  - `struct PolicyOutcome { let decision: PolicyDecision; let ruleAllowCacheability: CELDecisionCacheability }`. `PolicyDecider.decide(...)` returns `PolicyOutcome`. Global allowlist and ancestor allowlist allows and `.currentEngine` give `.notCacheable`. `.cel` gives `CELPolicyDecisionMapping.policyDecision(cacheable.decision)` and `cacheable.cacheability`.

Private helpers in `CELPolicy.swift`: `CELAccessKind.other` (`.read` ↔ `.write`) and `CELPolicyRequest.with(access:) -> CELPolicyRequest` (every other field kept).

`CELPolicyContexts` becomes a `final class` that keeps each context it makes and exposes `inputVolatility` (the combination of all of them). `evaluate` reads it after the decision.

`decide(_:cacheScope:)` (the order matters: no second evaluation unless the first is a candidate):

```swift
guard request.secondaryPath == nil, case .singlePath = request.reach else { return notCacheable(evaluate(request)) }
switch cacheScope {
case .notCached: return notCacheable(evaluate(request))
case .requestedAccess: first = evaluate(request); return first.isCacheCandidate ? cacheable(first) : notCacheable(first)
case .requestedAndOtherAccess:
    first = evaluate(request); guard first.isCacheCandidate else { return notCacheable(first) }
    other = evaluate(request.with(access: request.access.other))
    return other.isCacheCandidate ? cacheable(first) : notCacheable(first)
}
```

`isCacheCandidate`: `inputVolatility == .stableOnly` and the decision is `.noRuleApplies` or `.decided` with `decision == .allow`. The returned decision is always the first one.

- [ ] **Step 1: Write failing tests**

```swift
// CELPolicyTests — scope .requestedAndOtherAccess unless named; process "T:a", no responsible unless named
@Test("a stable allow on both accesses is cacheable")                                 // "ALLOW" → .cacheable
@Test("a read allow with a write deny is not cacheable")                              // "access == WRITE ? DENY : ALLOW", READ → .notCacheable, decision allow
@Test("a write allow with a read deny is not cacheable")                              // Review Focus 1: "access == READ ? DENY : ALLOW", WRITE → .notCacheable
@Test("a readdir needs only its read result")                                         // Review Focus 2: same source as above with WRITE deny, READ, .requestedAccess → .cacheable
@Test("noRuleApplies from a stable false applies condition on both accesses is cacheable")  // applies "operation == \"readdir\"", operation "open" → .noRuleApplies, .cacheable
@Test("a consulted rule whose applies condition read responsible makes the decision not cacheable")
// rule 1 applies "responsible == null ? false : responsible.team_id == \"X\"" (false, no responsible), rule 2 "ALLOW" → allow, .notCacheable
@Test("deny and REQUIRE_AUTHORIZATION are never cacheable", arguments: ["DENY", "REQUIRE_AUTHORIZATION"])
@Test("a failed evaluation is never cacheable")                                       // the failing-expression fake that "an evaluation error gives failed with the rule ID" uses
@Test("notCached scope is never cacheable")                                           // "ALLOW", .notCached → .notCacheable
@Test("a secondary path or subtree request is never cacheable")                       // "ALLOW" with secondaryPath, and with reach .subtree → .notCacheable

// CELDecisionCacheabilityTests (translated FAARules, CELDecidingPolicy(CELPolicySources(...)))
@Test("a translated rule gives an allowed non-WebKit process a cacheable allow")
// FAARule(protectedPathPrefix: "/p", allowedSignatures: [ProcessSignature(teamID: "T", signingID: "a")]), process T:a → allow, .cacheable
@Test("a translated rule gives a WebKit helper a not cacheable allow")
// same rule plus responsible T:a; process apple:com.apple.WebKit.Networking → allow, .notCacheable
@Test("a translated write-only rule caches a read only for a process that may also write")   // Review Focus 3
// enforceOnWriteOnly: true; READ open by T:a → noRuleApplies, .cacheable; by a stranger → noRuleApplies, .notCacheable

// CELDecidingEquivalenceTests
@Test("the decision with a cache scope equals the decision without one for every scenario")
// FAARuleTranslationEquivalenceTests.scenarios: decide(request, cacheScope: .requestedAndOtherAccess).decision == decide(request)

// FileAuthEventAllowCacheScopeTests
@Test("open and readdir allow caching, every other operation does not")
// .open → .requestedAndOtherAccess, .readdir → .requestedAccess, FileOperation.allCases others → .notCached

// PolicyDeciderTests (existing tests compare outcome.decision)
@Test("the current engine is never cacheable")                                         // .currentEngine allow → .notCacheable
@Test("a global allowlist allow from the decider is not cacheable")                    // → .globallyAllowed, .notCacheable
@Test("a stable CEL allow on an open is cacheable")                                    // .cel, "ALLOW" → .cacheable
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the types and `CELPolicy` changes, then `allowCacheScope`, `PolicyQuery`, `PolicyOutcome`. In `FileAuthPipeline`, the two `PolicyDecider.decide` call sites read `.decision` (responses do not change in this task) and `allowIsCacheable` uses `event.allowCacheScope != .notCached` in place of `cachesAllowResponse`. Update `FileAuthPipelineTests` "allow for a regular file move that no rule covers is cached" to expect `cache == false` and rename it "allow for a regular file move that no rule covers is not cached (ES does not cache rename)".
- [ ] **Step 4: Run, expect PASS.** Also run `PolicyDeciderTests`, `CELDecidingPolicyTests`, `CELShadowEvaluatorTests`, `FileAuthPipelineTests`, `FileAuthPipelineCELEngineTests`.
- [ ] **Step 5: Commit** `feat(cel): work out whether a CEL decision can be cached for an open or a readdir`

---

### Task 3: Pipeline sends cacheable rule allows

**Files:**
- Modify: `opfilter/Filter/FileAuthPipeline.swift`, `opfilter/Filter/BundleProtectionEvaluator.swift` (rename `isBundleWrite(path:)` → `isInBundleScope(path:)`; it reads only the path), `opfilter/main.swift` (new init argument), every `FileAuthPipeline(` call site in `Tests/` (41: `FileAuthPipelineTests`, `FileAuthPipelineAuthorizationTests`, `FileAuthPipelineCELEngineTests`, `FAAFilterInteractorTests`), `Tests/BundleProtectionEvaluatorTests.swift` (rename)
- Test: `Tests/FileAuthPipelineCELEngineTests.swift`, `Tests/FileAuthPipelineTests.swift`, `Tests/FileAuthPipelineAuthorizationTests.swift`

**Interfaces:**
- Consumes: `PolicyOutcome`, `FileAuthEvent.allowCacheScope` (Task 2), `PolicyGeneration.respondAllow(cacheable:decidedAt:respond:)`.
- Produces:
  - `FileAuthPipeline.init` takes a required `auditLogAllowDecisionsProvider: @escaping @Sendable () -> AuditLogAllowDecisions` (after `bundleProtectionEvaluator`). `main.swift` passes `{ policyRepository.auditLogAllowDecisionsSetting().effectiveAllowDecisions }`. Tests pass `{ .omitted }` unless they test the gate.
  - `SlowWorkItem.policySnapshot: PolicySnapshot`, taken on the hot path with the policy.
  - `BundleProtectionEvaluator.isInBundleScope(path: String) -> Bool` (same body as `isBundleWrite`).

Gates (private, in `FileAuthPipeline`):
- Hot-path global allow and classification `noRuleApplies` (`allowIsCacheable`): `allowCacheScope != .notCached`, no path of the event in bundle scope, WebKit gate, `aCELRuleReadsResponsible` switch.
- Rule decision (`ruleAllowIsCacheable(_ outcome: PolicyOutcome, bundleDecision: PolicyDecision?, event:, policy:) -> Bool`), checked in this order: `outcome.ruleAllowCacheability == .cacheable`, `outcome.decision.isAllowed`, `bundleDecision == nil`, no path of the event in bundle scope, WebKit gate, then `auditLogAllowDecisionsProvider() == .omitted` last.
- The hot `processLevelOnly` branch and the slow path send an allow through `policyGeneration.respondAllow(cacheable:decidedAt:) { event.respond(true, $0) }`; a deny stays `event.respond(false, false)`. `handleDecisionWithAuthorization` does not change (session allows stay `cache: false`).

- [ ] **Step 1: Write failing tests**

```swift
// FileAuthPipelineCELEngineTests — each test calls pipeline.stop()
@Test("a stable CEL allow on an open is cached on the hot path")          // replaces "a CEL-only rule allows and the allow is not cacheable"; "ALLOW" → cache == true
@Test("a stable CEL allow on an open is cached on the slow path")
// "false ? (process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY) : ALLOW": the analysis reads ancestors, so the event goes to the
// slow path, but the taken branch does not → slowPathProcessedCount == 1, cache == true
@Test("a CEL allow whose write access denies is not cached")              // "access == WRITE ? DENY : ALLOW", read open → cache == false
@Test("a CEL allow that reads responsible is not cached")                 // "responsible == null ? ALLOW : ALLOW" → cache == false
@Test("a CEL allow on a rename is not cached")                            // operation .rename, "ALLOW" → cache == false
@Test("the current engine never caches a rule allow")                     // .currentEngine FAARule allowedProcessPaths ["/usr/bin/test"] → cache == false
@Test("a CEL allow is not cached while allow decisions are logged")       // auditLogAllowDecisionsProvider { .logged } → cache == false; { .omitted } → true
@Test("a CEL allow decided before a policy change is not cached")         // pass a PolicyGeneration; the policy provider calls advance() before it returns, which is after the hot path took its snapshot → cache == false

// FileAuthPipelineTests (bundle protection enabled, path "/Applications/Example.app/Contents/Info.plist", read open)
@Test("a read open inside a protected bundle that no rule covers is not cached")   // EXISTING BUG fix: .currentEngine([]) → allowed, cache == false
@Test("a globally allowed read open inside a protected bundle is not cached")      // allowlist matches the process → .globallyAllowed, cache == false
@Test("a CEL allow inside a protected bundle is not cached")                       // CEL rule on "/Applications/Example.app" "ALLOW" → cache == false

// FileAuthPipelineAuthorizationTests
@Test("an allow from an active authorization session is not cached")      // Review Focus 4: CEL "REQUIRE_AUTHORIZATION", session already active → allowed, cache == false
```

In the existing test "a false applies condition gives noRuleApplies and an allow that is not cached", replace the comment above it: the allow is not cached because the WRITE evaluation denies.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Add `auditLogAllowDecisionsProvider` to every call site first, so the suite builds; then the rename, the snapshot on `SlowWorkItem`, the gates and the two response sites.
- [ ] **Step 4: Run, expect PASS.** Run the full `FileAuthPipelineTests`, `FileAuthPipelineAuthorizationTests`, `FileAuthPipelineCELEngineTests`, `FAAFilterInteractorTests`, `BundleProtectionEvaluatorTests`. Build opfilter: `xcodebuild build -scheme opfilter -destination 'platform=macOS'`, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Commit** `feat(opfilter): cache CEL allows on opens and readdirs and never inside bundle scope`

---

### Task 4: Cache clear failure and audit setting change

**Files:**
- Create: `opfilter/EndpointSecurity/ESCacheClearer.swift`
- Modify: `opfilter/Filter/PolicyGeneration.swift`, `opfilter/EndpointSecurity/ESInboundAdapter.swift` (init takes `policyGeneration`; the three `checkCacheClear(es_clear_cache(client), …)` calls become `cacheClearer?.clear()`), `opfilter/main.swift:282` (pass `policyGeneration`), `opfilter/XPC/XPCServer.swift` (`setAuditLogAllowDecisions` calls `context.adapter.clearCache()` after the repository write)
- Test: `Tests/PolicyGenerationTests.swift`, `Tests/ESCacheClearerTests.swift` (new)

**Interfaces:**
- Consumes: `PolicyGeneration` (existing), `checkCacheClear(_:client:)`.
- Produces:
  - `struct CacheClearTicket: Equatable` (opaque sequence number).
  - `enum CacheClearOutcome { case succeeded, failed }`
  - `PolicyGeneration.beginCacheClear() -> CacheClearTicket`: under the lock, advances the generation and the requested-clear count.
  - `PolicyGeneration.finishCacheClear(_ ticket: CacheClearTicket, outcome: CacheClearOutcome)`: on `.succeeded`, the last succeeded clear becomes `max(current, ticket)`.
  - `respondAllow` sends `cacheable && generation matches && lastSucceededClear == lastRequestedClear`. A new `PolicyGeneration` starts with both at `0` (caching on).
  - `final class ESCacheClearer: @unchecked Sendable { init(policyGeneration: PolicyGeneration, clear: @escaping @Sendable () -> es_clear_cache_result_t, scheduleRetry: @escaping @Sendable (@escaping @Sendable () -> Void) -> Void); func clear() }`. `clear()` begins a ticket, calls `clear`, logs with `checkCacheClear(_:client: .fileAccess)`, finishes the ticket, and on failure schedules one retry unless a retry is already scheduled (state under `OSAllocatedUnfairLock`). The retry clears the scheduled state, then calls `clear()`.
  - `ESInboundAdapter.start` makes the clearer after `es_new_client`, with a private serial queue labelled `uk.craigbass.clearancekit.es-cache-clear-retry` and `scheduleRetry: { work in retryQueue.asyncAfter(deadline: .now() + ESCacheClearer.retryDelay, execute: work) }`, `static let retryDelay: DispatchTimeInterval = .seconds(1)`.

The jail client keeps its own `PolicyGeneration` and its clear calls do not change (scope of the spec is the FAA client).

- [ ] **Step 1: Write failing tests**

```swift
// PolicyGenerationTests
@Test("an allow sent while a cache clear is not finished is not cached")      // beginCacheClear(), new snapshot, respondAllow(cacheable: true) → false
@Test("an allow after a successful clear is cached")                          // begin, finish(.succeeded), new snapshot → true
@Test("an allow after a failed clear is not cached")                          // begin, finish(.failed), new snapshot → false
@Test("an older clear that succeeds does not turn caching on while a newer clear is not finished")  // Review Focus 5
// t1 = begin, t2 = begin, finish(t1, .succeeded) → false; finish(t2, .succeeded) → true
@Test("a newer successful clear turns caching on after an older one failed")  // t1 failed, t2 succeeded → true

// ESCacheClearerTests — FakeClearResults returns ES_CLEAR_CACHE_RESULT_* in order; FakeRetryScheduler stores the work
@Test("a failed clear turns caching off and schedules one retry")             // [ERR_THROTTLE] → respondAllow false, scheduled count == 1
@Test("a successful retry turns caching on")                                  // [ERR_THROTTLE, SUCCESS], run the stored work → respondAllow true
@Test("a second failure while a retry is scheduled schedules no second retry")  // Review Focus 5: [ERR_THROTTLE, ERR_INTERNAL], clear() twice → scheduled count == 1
@Test("a retry that fails schedules the next retry")                          // [ERR_THROTTLE, ERR_THROTTLE], run work → scheduled count == 2, respondAllow false
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `PolicyGeneration`, then `ESCacheClearer`, then the adapter, `main.swift` and `XPCServer` wiring.
- [ ] **Step 4: Run, expect PASS.** Also run `FileAuthPipelineTests` (generation behaviour). Build opfilter, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Commit** `feat(opfilter): stop caching allows until an ES cache clear succeeds and clear on audit setting change`

---

### Task 5: Rule allow cache counters

**Files:**
- Modify: `opfilter/Filter/PipelineMetrics.swift`, `opfilter/Filter/FileAuthPipeline.swift` (count in the rule-allow response sites of Task 3), `Shared/PipelineMetricsSnapshot.swift`, `opfilter/XPC/XPCServer.swift` (`pushMetrics`), `clearancekit/Monitor/CELShadow/CELShadowView.swift`, `Tests/MetricsBroadcasterTests.swift` (init call)
- Test: `Tests/PipelineMetricsSnapshotCodingTests.swift`, `Tests/FileAuthPipelineCELEngineTests.swift`

**Interfaces:**
- Consumes: the rule-allow response sites (Task 3).
- Produces:
  - `PipelineMetrics.ruleAllowsCached: UInt64`, `PipelineMetrics.ruleAllowsUncached: UInt64`. One of them increases for every allow that `PolicyDecider` decided (both engines, hot and slow path), by the cache flag that `respondAllow` passed to `event.respond`. Session allows, global allows and classification `noRuleApplies` do not count.
  - `PipelineMetricsSnapshot.ruleAllowsCached`, `.ruleAllowsUncached` (init parameters after `activeRuleCount`). Coding keys `"ruleAllowsCached"`, `"ruleAllowsUncached"`: always encoded, decoded with `containsValue(forKey:)`, else `0`.
  - CEL screen counters: "Rule allows cached" and "Rule allows not cached", next to the existing counters and the mean CEL evaluation time, which is the measured cost of one uncached decision.

- [ ] **Step 1: Write failing tests**

```swift
// PipelineMetricsSnapshotCodingTests
@Test("rule allow cache counters survive a secure-coding round trip")       // 21, 22 → decoded equal
// extend "a payload without shadow counters decodes with zero shadow counters": ruleAllowsCached == 0, ruleAllowsUncached == 0
// FileAuthPipelineCELEngineTests
@Test("a cached and an uncached CEL allow each add one to their counter")  // "ALLOW" open → metrics.ruleAllowsCached == 1; ".logged" → ruleAllowsUncached == 1
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Update every `PipelineMetricsSnapshot(` call site.
- [ ] **Step 4: Run, expect PASS.** Build the app: `xcodebuild build -scheme clearancekit -destination 'platform=macOS'`, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Commit** `feat: show how many rule allows opfilter caches`

---

### Task 6: Cacheability hint in the JSON rule screen

**Files:**
- Create: `Shared/CEL/CELCacheabilityHint.swift`
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONEditorState.swift`, `clearancekit/Configure/CELRules/CELRuleJSONEditorView.swift` (`checkStatus`)
- Test: `Tests/CELCacheabilityHintTests.swift` (new), `Tests/CELRuleJSONEditorStateTests.swift`

**Interfaces:**
- Consumes: `CELRuleDefinitionCompiler.compile(_:source:)`, `CELRule.readsResponsible`, `CELRule.readsAncestors`.
- Produces:
  - `enum CELCacheabilityHint: Equatable, Sendable { case alwaysCacheable, notCacheableForSomeProcesses; init(for definition: CELRuleDefinition) }`. A compiled rule that reads `responsible` or ancestors in either program gives `.notCacheableForSomeProcesses`. A definition that does not compile gives `.alwaysCacheable` (opfilter enforces it as deny-all, which reads no input).
  - `CELRuleJSONEditorState.cacheabilityHint: CELCacheabilityHint?` (`private(set)`): set by a clean `check()`, `nil` after a failed check or a text change.
  - `CELRuleJSONEditorView` shows, under "The rule is valid.", an info note for `.notCacheableForSomeProcesses`. Product copy: "This rule checks the responsible process or process ancestors. For processes that reach those checks, ClearanceKit checks every file access instead of letting macOS remember the answer." The note does not change the Save button.

- [ ] **Step 1: Write failing tests**

```swift
// CELCacheabilityHintTests
@Test("a rule that reads only the process and the access is always cacheable")   // evaluation "process.team_id == \"T\" ? ALLOW : DENY"
@Test("a rule that reads responsible in either program is not cacheable for some processes", arguments: [(nil, "responsible == null ? DENY : ALLOW"), ("responsible != null", "ALLOW")])
@Test("a rule that reads process ancestors is not cacheable for some processes")  // "process.ancestors.exists(a, a.team_id == \"T\") ? ALLOW : DENY"
@Test("a rule that does not compile is always cacheable")                          // evaluation "ALLOW &&"

// CELRuleJSONEditorStateTests
@Test("a clean check sets the cacheability hint")                                  // responsible-reading rule → .notCacheableForSomeProcesses
@Test("an edit after a clean check clears the cacheability hint")                  // → nil
@Test("the cacheability hint does not block save")                                 // definitionToSave != nil with .notCacheableForSomeProcesses
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the hint, the state property and the note.
- [ ] **Step 4: Run, expect PASS.** Build the app, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Manual check (owner).** Install the same build of the app and opfilter. Save a CEL rule `"evaluate": "ALLOW"` on a test directory; open a file there twice; "Rule allows cached" increases by one and the second open does not reach opfilter. Edit the rule to `responsible == null ? DENY : ALLOW`; Check shows the note; Save still works.
- [ ] **Step 6: Commit** `feat(app): say when a CEL rule cannot always be cached`
