# CEL Cacheability and Performance Cost — Design

**Status:** Approved (owner: deliver until done; builder-check rulings recorded)
**Date:** 2026-12-08
**Issue:** #204 (tracking: #208)

## Intent

Today every allow that a rule decides is sent to Endpoint Security with `cache: false`, so every later access by the same program to the same file comes back to opfilter. On the owner's machine one CEL decision costs about 200 µs, and the shadow queue dropped 8% of events under load. Caching the allows that are safe to cache removes most of that work.

The owner approved: opfilter caches rule-decided allows when the CEL evaluation shows the result is fixed for that program, file and access; the editor warns when a rule cannot always be cached.

## Goals

- Cache an allow that a CEL rule decides when the result cannot change for later accesses that ES would answer from its cache.
- Never cache an allow that a later access with different inputs could turn into a deny.
- Show the user, in the JSON rule screen, when a rule can make accesses uncacheable, and the measured cost of an uncached decision.

## Non-goals

- Caching denies (unchanged: denies are never cached).
- Caching when the old engine decides (`cel_engine_decides` off): unchanged, never cached.
- Time-based or tag-based inputs (#202): not in the CEL subset yet.
- Changing the global-allow / no-rule cache gate beyond the open-flags change below.

## Anti-goals

- A cached allow for a WebKit helper (or any process) whose decision read `responsible` or `ancestors`.
- A cached read allow that later lets a write through.
- Extra work on the AUTH path beyond reading flags the interpreter already sets.

## Constraints

- ES caches an AUTH result per process executable and target file, for one event type. Every process that runs the same executable shares the entry. (Comment in `FileAuthPipeline.allowIsCacheable`.)
- For `AUTH_OPEN`, `es_respond_flags_result(…, authorizedFlags, cache)` caches the authorized flags; a later open that asks for other flags is sent to the client again.
- `PolicyGeneration.respondAllow` already makes a policy change and `es_clear_cache` safe against a cacheable allow decided under the old policy.
- Domain code (`Shared/CEL/`) stays pure; the interpreter walks the IR with an explicit stack.

## Approaches considered

| Option | Trade-off |
|---|---|
| A. Static per-rule cacheability from `CELAnalysis` | Simple, but every translated `FAARule` reads `responsible` on its WebKit branch, so no translated rule could ever be cached. |
| **B. Per-evaluation tracking** of the inputs the taken branches read | Exact: a non-WebKit process takes the branch that reads only its own identity, so its allow is cacheable; a WebKit helper reads `responsible`, so its allow is not. Small change: the interpreter already records `responsible` reads (#203 Task 10). **Chosen.** |

## Design

### 1. Inputs read during an evaluation

`CELEvaluationContext` records which input kinds the taken branches read, across the applies condition and the evaluation of one rule:

- **Stable inputs** — fixed for one executable, one target file and one access: `path`, `access`, `operation`, and the `path`, `team_id`, `signing_id`, `signature` fields of `process`.
- **Volatile inputs** — can differ between two processes that share one executable: any read of `responsible` (including `responsible == null`), any read of `ancestors` (of `process` or `responsible`).

New value: `CELInputVolatility` with cases `.stableOnly` and `.readsVolatileInput`. The interpreter sets `.readsVolatileInput` at the same IR nodes that already record the checked process (`loadVariable(.responsible)`) and at `loadAncestors`. Lazy: an untaken branch, a short-circuited operand or a loop iteration that does not run never sets it.

### 2. Which events can be cached

`ESMessage.h`: of the events opfilter subscribes to, only `AUTH_OPEN` (key: the file) and `AUTH_READDIR` (key: the directory) support caching; ES ignores the cache flag for rename, unlink, link, create, truncate, exchangedata, clone and copyfile. So only opens and readdirs are ever answered with `cache: true`.

### 3. Cacheability of one decision (rulings after the builder check)

`ESClient.h`, `es_respond_flags_result`: a later cache hit is allowed only if its flags are a subset of the authorized flags, and **denied otherwise** — it does not come back to opfilter. So an open cannot be cached for "the read flags only". Ruling: an open stays answered with `UInt32.max` on allow, and an open allow is cached only when the program would be allowed for **both** read and write:

- `PolicyDecider` evaluates the event as asked. If the result is a CEL `allow` or a CEL `noRuleApplies`, with `.stableOnly` for every consulted rule, it evaluates the same event once more with the other access kind (READ → WRITE). The open is cacheable only if that second result is also `allow` or `noRuleApplies` with `.stableOnly`. (Two CEL evaluations of about 1 µs each.)
- A readdir is a read-only operation: it is cacheable when its READ result is `allow` / `noRuleApplies` with `.stableOnly`.
- Denies, `REQUIRE_AUTHORIZATION`, failed decisions, session allows, secondary-path and subtree events, and every decision made by the old engine are never cached.
- **Bundle protection:** an event whose path is inside bundle-protection scope is never cached, and on the slow path an event with a bundle decision is never cached. This also applies to the existing `noRuleApplies` / `globallyAllowed` cache path: today a cached read allow with `UInt32.max` on a file inside a protected bundle lets a later write skip bundle protection (EXISTING BUG, fixed here).
- **Audit:** when `AuditLogAllowDecisions` is `.logged`, rule-decided allows are not cached (every allow keeps its audit line). A change of that setting calls `es_clear_cache`.
- **Cache clear failure:** if `es_clear_cache` fails (for example `ES_CLEAR_CACHE_RESULT_ERR_THROTTLE`), opfilter stops sending `cache: true` for every event until a later clear succeeds, and retries the clear. Without this, allows cached under the old rules would stay after a rule was made stricter.
- The existing WebKit gate (`anyRuleChecksResponsibleProcess`) still applies. The global `aCELRuleReadsResponsible` switch stays for `globallyAllowed` allows only.

`CELPolicyDecisionMapping` carries a `CELDecisionCacheability` (`.cacheable` / `.notCacheable`) with the decision.

### 4. Pipeline

When the result is `.cacheable` and every gate above passes, the hot path and the slow path call `policyGeneration.respondAllow(to:cacheable: true, decidedAt:)`. `PolicyGeneration` still turns a decision made under an older policy into `cache: false`.

### 5. Editor warning

- `CELAllowRisk`-style static check in `Shared/CEL/`: `CELCacheabilityHint(for: CELRuleDefinition)` returns `.alwaysCacheable` when neither compiled program's `CELAnalysis` reads `responsible` or `ancestors`, else `.notCacheableForSomeProcesses`.
- The JSON rule screen shows, after a clean Check, a note for `.notCacheableForSomeProcesses` (product copy) that says ClearanceKit checks every access by those processes instead of letting macOS remember the answer. Ruling: no number — no measurement of the user's own rule exists, and adding timing to the AUTH path is out of scope.
- The warning does not block Save.

### 6. Metrics

New counters through `CELShadowMetrics`-style plumbing into `PipelineMetricsSnapshot` (encode always, decode only when present): `ruleAllowsCached`, `ruleAllowsUncached`. Shown on the CEL screen so the owner can see the effect.

## Testing

- Interpreter: volatility is `.stableOnly` for a signature-only rule; `.readsVolatileInput` when the taken branch reads `responsible`, `responsible == null`, or `ancestors`; stays `.stableOnly` for an untaken branch, a short-circuited operand, and a loop over ancestors that never runs is still a read of `ancestors` (the list is loaded) — pin this.
- Policy: a consulted rule whose applies condition read `responsible` and was false makes the decision not cacheable; secondary path and subtree never cacheable; deny never cacheable.
- Equivalence: for every #201/#203 scenario, the decision kind is unchanged by this work (cacheability is extra data only).
- Translated rules: a non-WebKit process gets `.cacheable` on an allow; a WebKit helper gets `.notCacheable`.
- Pipeline: hot and slow path send `cache: true` for a cacheable CEL allow, `false` otherwise; old engine still `false`; a policy change between decision and response sends `false` (existing `PolicyGeneration` behaviour).
- Open cacheability: read allow + write deny → not cached; read allow + write allow (stable) → cached; readdir read allow → cached; bundle-scope path → never cached (also for `noRuleApplies` / `globallyAllowed`); `.logged` audit setting → rule allows not cached; failed cache clear → nothing cached until a clear succeeds.
- Editor hint and metrics counters.

## Risks

- **ES cache identity.** The cache key is the file, not its path (`ESClient.h`: "Cache key is generally the involved files, with modifications to those files invalidating the cache entry"; renames and links are not stated). A hard link can make one cached entry answer for another path. Ruling: accept, as for today's cached `noRuleApplies` / `globallyAllowed` allows; creating a link or rename from or into a protected path is itself an `AUTH_LINK` / `AUTH_RENAME` that rules decide, and only an allowed program can do it.
- `process.path` differs for a hard link to the same executable, but the binary and its signature are the same; accepted.
- **Volume.** Fewer events reach opfilter, so audit-log lines and allow-event streams for cached accesses disappear after the first access. This is already true for `noRuleApplies`.

## Left to the builder

- Type and file names beyond those named here.
- Product copy for the editor note.
