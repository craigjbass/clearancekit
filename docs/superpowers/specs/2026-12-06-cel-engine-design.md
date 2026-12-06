# Clean-Room CEL Engine — Design

**Status:** Implemented (shadow mode)
**Date:** 2026-12-06
**Issue:** #201 (tracking: #208)

## Intent

ClearanceKit moves to a model where CEL (Common Expression Language) expressions are the default way to write FAA rules. The final model (#208) has event tags, YAML rules with a title, a description and a MITRE ATT&CK mapping, an `applies` condition and an evaluation condition.

This design covers the first part only: a CEL engine written from scratch in Swift, a translator from the current `FAARule` to CEL, and a shadow mode. Shadow mode runs the CEL form of every real rule next to the current engine and records each decision that is different. The current engine still makes every decision.

Shadow mode gives evidence, on real events, that the engine and the translation are correct before CEL makes any decision (#207).

## Goals

- A CEL engine in `Shared/` with no third-party dependency.
- Compile each expression one time, at policy load. Evaluation does no parsing.
- Evaluate thousands of events per second at a small fraction of one core. The benchmark sets the exact number (see Performance).
- Static analysis that returns the variables an expression reads, for lazy ancestry now and for cacheability later (#204).
- A translator that converts every `FAARule` (built-in, user, MDM, presets) to an equivalent CEL rule.
- Shadow mode that compares the two engines on real events, with no added latency on the AUTH path.
- A screen in the app that shows the differences, so the owner can see the cause of a mismatch without `log stream`.

## Non-goals

- CEL makes no allow or deny decision in this work.
- No YAML, no rule editor, no MITRE fields, no event tags, no new rule storage or signing. Those are #202, #203, #205 and #206. There is no storage change: the shadow-mode feature flag uses the existing signed `feature_flags` table, with no migration.
- No `matches()` regex (#209).
- No change to the global allowlist, jail rules or bundle protection.

## Anti-goals

- A shadow mode that adds latency or ancestry fetches to the AUTH path.
- An engine that can crash opfilter, or exceed the ES deadline, on any rule input.
- An evaluator design that a later bytecode VM cannot replace without a rewrite of the front end or the tests.

## Constraints

- **ADR-O09 — zero third-party Swift dependencies.** No CEL package. The reason is supply-chain risk. A CEL library is acceptable in domain code from an architecture view, because a CEL library does no I/O.
- **Domain placement.** The engine and the translator are pure Swift in `Shared/`, with no I/O. They can import `Foundation` for basic types only. The binding from `FileAuthEvent` to CEL variables, and the shadow stage, are adapters in `opfilter/Filter/`.
- **Rule UUIDs do not change.** A translated rule keeps the UUID of its source `FAARule`.
- **AR-51.** No new dependency of any kind.
- **Tests** use Swift Testing (`@Suite`, `@Test`, `#expect`). New code is TDD. Fakes are named `Fake…`.

## Approaches

### Evaluator

| Option | Trade-off |
|---|---|
| **A. Typed tree interpreter** | Simplest to write, test and debug. Static analysis and the cost model read the same tree. Each node costs one recursive call plus a `switch`. |
| B. Closure compilation | No `switch` dispatch, but each closure call has ARC overhead. Harder to debug. Still needs the tree for static analysis. |
| C. Bytecode VM | Most predictable cost. Most work: instruction set, jump compiler, separate debug view. |

**Chosen: A, designed so that C can replace A later** (see Evaluator design). At 5,000 events per second, 2 µs per evaluation uses 1% of one core. On these rules, most of the cost is string comparison, not node dispatch.

### Evaluation result

| Option | Trade-off |
|---|---|
| **A. The expression returns a decision constant** (`ALLOW`, `DENY`, `REQUIRE_AUTHORIZATION`) | One ordered expression keeps the criteria order of the current engine. Santa's CEL rules use the same model. |
| B. One boolean expression per outcome | Simpler expressions, but the schema fixes the order of outcomes. The fixed order can change existing decisions, because an ancestor allow comes after authorization today. |

**Chosen: A.**

### Process selection

| Option | Trade-off |
|---|---|
| A. The binding layer selects a `subject` | Short translated rules. The selection is hidden from the rule. |
| **B. The rule selects between `process` and `responsible` in CEL** | All logic is visible in the rule. The engine needs `null`, and each translated rule repeats its criteria chain on two branches. |

**Chosen: B.** Until tags exist (#202), the translator expands `responsibleProcessChecks` into a literal list of signatures.

### `matches()`

Swift `Regex` and `NSRegularExpression` are available with no dependency, but both are backtracking engines. A bad pattern in a user or MDM rule gives an attacker a ReDoS path against the ES deadline. Both also differ from CEL's RE2 semantics. **Chosen: no `matches()` in this work. #209 adds a linear-time RE2 matcher.**

### Shadow mode placement

| Option | Trade-off |
|---|---|
| **A. After the ES response, on a background queue** | No added AUTH latency. The shadow stage can fetch ancestry that the current engine did not need. |
| B. Inline, next to `evaluateAccess` | Same input, but adds CPU and possible ancestry waits to the AUTH path. |

**Chosen: A.**

## Design

### Components

```
Shared/CEL/
  CELLexer            source text → tokens
  CELParser           tokens → syntax tree
  CELTypeChecker      syntax tree + environment → typed IR, or typed errors
  CELIR               typed IR node types, constant pool, slot table
  CELCostModel        IR → static cost bound
  CELAnalysis         IR → set of variables and fields read
  CELCompiledExpression  protocol: evaluate(context) → Result<CELValue, CELError>
  CELCompiler         source → CELCompiledProgram (expression, analysis, cost, source)
  CELTreeInterpreter  conformance to CELCompiledExpression that walks the IR
  CELEnvironment      variable and function declarations for FAA rules
  CELRule             applies path part + applies condition + evaluation (compiled)
  CELPolicy           rule selection and decision combining (mirror of checkFAAPolicy)
  FAARuleTranslator   FAARule → CEL source text for CELRule

opfilter/Filter/
  CELEventBinding     FileAuthEvent + process facts → CEL evaluation context
  CELShadowEvaluator  runs both engines after respond, compares, records
  CELShadowMetrics    shadow counters, owned by CELShadowEvaluator
  CELShadowMismatchBuffer  ring buffer of the most recent mismatch records

clearancekit/App/
  ServiceBuildCompatibility  same-build check (ADR-A11) for every new selector
```

`Shared/CEL/` is my call for the folder name. The files follow the one-type-per-file practice of the repo.

### Language subset

- Types: `bool`, `int`, `string`, `list`, `null`, process records, decision constants.
- Operators: `== != < <= > >=`, `&& || !`, `? :`, `in`.
- String functions: `startsWith`, `endsWith`, `contains`, `size`.
- Macros: `exists`, `all`.
- Not included: `matches_glob` (see below), `matches()`, `map`, `filter`, maps as values, timestamps, durations, `double`, `uint`, `bytes`.

`matches_glob` is not in this work (my call). The translator never writes it, because the path goes in `appliesPath`. `pathIsProtected` is a containment test, not a whole-string match, and `globMatches` backtracks, so a static cost bound cannot cover it without a limit on pattern shape. #203 decides the path function for user-written rules.

CEL semantics apply. Two of them matter here:

- `&&` and `||` are commutative with respect to errors. `false && <error>` is `false`, and `<error> && false` is also `false`.
- An evaluation that returns an error at the end is an error result, not a deny. In shadow mode, an error result counts as a mismatch with its own kind.

**Deviation: string semantics.** String `==`, `in`, ordering, `startsWith`, `endsWith` and `contains` use Swift `String` semantics (canonical equivalence), not CEL code-point semantics. `checkFAAPolicy` uses Swift semantics, and shadow mode must compare like with like. #203 revisits this before user-written rules or CEL decisions.

### Environment (variables)

| Variable | Type | Notes |
|---|---|---|
| `path` | `string` | Path of the event that this rule is evaluated for. |
| `access` | constant `READ` or `WRITE` | From `AccessKind`. |
| `operation` | `string` | `FileOperation.rawValue`. |
| `process` | process record | The process that made the request. |
| `responsible` | process record or `null` | `null` when the responsible process is unknown. |

Process record fields: `path`, `team_id`, `signing_id`, `signature` (`"<team_id>:<signing_id>"`), `ancestors` (list of ancestor records, lazy). Ancestor record fields: `path`, `team_id`, `signing_id`, `signature`.

`team_id` follows the current rules: `apple` for Apple platform binaries, and an empty string for a process with no code signature.

### Evaluator design

The first back end is a tree interpreter. These constraints keep a later bytecode VM possible with no change to the front end, the analysis or the tests:

1. **One IR.** The front end lowers each expression to a typed IR tree. The interpreter, `CELAnalysis`, `CELCostModel` and a later bytecode compiler all read the same IR.
2. **Back end behind a protocol.** Callers use `CELCompiledExpression`, which returns `Result<CELValue, CELError>`. The tree interpreter is one conformance. A VM becomes a second conformance.
3. **Slots, not names.** The IR refers to variables and fields by numeric slot and to constants by index into a constant pool. A literal list on the right side of `in` becomes a `Set` in the pool.
4. **Explicit control flow.** `&&`, `||` and `? :` are short-circuit nodes. `exists` and `all` lower to loop nodes with an iteration-variable slot, not to closures.
5. **Explicit lazy loads.** Reading `ancestors` is a load node. The context calls the ancestry provider on the first read of each process's ancestors, and keeps the result for the rest of the evaluation.
6. **One value enum.** Runtime values are one Swift enum. No `Any`, no protocol existentials, no closure captures on the hot path.
7. **Shared tests.** Conformance, fuzz and benchmark tests run against `CELCompiledExpression`. When a VM exists, a differential test runs both back ends on the same inputs and expects the same results.

### Limits

- **Cost limit.** `CELCostModel` computes a static upper bound for each expression, as a fixed part plus a part per ancestor. Evaluation does not cut the ancestor list, because `checkFAAPolicy` scans every ancestor and a cut list gives different decisions on deep process trees. The bound for a loop over `ancestors` is the body cost multiplied by the ancestor count. opfilter rejects a rule whose fixed part or per-ancestor part is above the limit at policy load. The limit values are the builder's call, based on the benchmark.
- **Cost limit values.** `CELCostLimit.faaRule` is a fixed part of 10,000 and a per-ancestor part of 1,000.
- **Source limits.** The lexer rejects a source longer than 262,144 Unicode scalars (`CELLexer.maximumSourceLength`). Translated rules repeat each list for `process` and `responsible`, so a large rule needs this length. The parser rejects a nesting depth above 64 (`CELParser.maximumNestingDepth`) and a tree height above 256 (`CELParser.maximumExpressionHeight`). The height limit counts chains of `||`, `&&`, relations and member access. Both checks run before recursion, and every walk over the IR is iterative or tested at these limits, so deep input cannot overflow the stack.
- **No crash path.** No `fatalError`, `precondition` or force-unwrap in the new CEL code on any path that input reaches. Errors are typed values.

### Rule shape and selection (`CELRule`, `CELPolicy`)

A `CELRule` holds:

- `id` (the UUID of the source `FAARule`), `source`
- `appliesPath`: the existing path expression (`protectedPathPrefix`) and its `DoubleStarParentMatching`
- `appliesCondition`: an optional compiled boolean expression
- `evaluation`: a compiled expression that returns a decision constant
- `authorizationSessionDuration`

`CELPolicy` mirrors the structure of `checkFAAPolicy` in `Shared/FAAPolicy.swift`:

- Find rules whose `appliesPath` matches the path (`pathIsProtected`).
- Sort by path specificity, then rules with an applies condition first, then source order. This is the same order as today. Today `enforceOnWriteOnly` is the tie-break, and the translator writes `enforceOnWriteOnly` as the applies condition. The builder must make the tie-break give the same order as today for every translated rule.
- For each rule, evaluate the applies condition. If false, go to the next rule. If true, evaluate the evaluation expression and return its decision.
- Secondary path and subtree reach: same as today (`pathContainsProtectedPaths`, `moreRestrictiveDecision`). A rule found by subtree reach is evaluated with `access == WRITE`, as today.

### Translator (`FAARuleTranslator`)

Input: one `FAARule`. Output: CEL source text for the applies condition and the evaluation expression, plus the `appliesPath` and the session duration. The translator emits source text and does not build IR directly, so every translated rule goes through the same parser and type checker as a rule a user writes.

- `enforceOnWriteOnly: true` becomes the applies condition `access == WRITE`.
- The evaluation expression is a ternary chain, in the order of `decision(for:identifiedSubject:)`:
  1. `requireValidSigning` and `team_id == ""` → `DENY`
  2. process path in `allowedProcessPaths` → `ALLOW`
  3. signature matches `allowedSignatures` → `ALLOW`
  4. signature matches `authorizedSignatures` → `REQUIRE_AUTHORIZATION`
  5. `requiresAuthorization` and `team_id != ""` → `REQUIRE_AUTHORIZATION`
  6. an ancestor path in `allowedAncestorProcessPaths` → `ALLOW`
  7. an ancestor signature matches `allowedAncestorSignatures` → `ALLOW`
  8. otherwise → `DENY`
- The translator leaves out a step whose list is empty or whose flag is false. A rule with no ancestor criteria therefore never reads `ancestors`.
- Signature wildcards: `X:Y` becomes `p.signature == "X:Y"` (or a member of a literal `in` list). `X:*` becomes `p.team_id == "X"`. `*:Y` becomes `p.signing_id == "Y"`. `*:*` becomes `true`.
- Process selection: the full chain is written two times.

```
process.signature in [<responsibleProcessChecks, expanded>]
  ? (responsible == null ? DENY : <chain on responsible>)
  : <chain on process>
```

When a check list has wildcards, the translator writes the same wildcard expansion as above in place of `in`.

Example — the built-in `/etc/pam.d` rule (default check list shortened):

```
applies.path:      /etc/pam.d
applies.condition: access == WRITE
evaluation:
  process.signature in ["apple:com.apple.WebKit.Networking", ...]
    ? (responsible == null ? DENY
       : responsible.signature in ["apple:com.apple.installer", "apple:com.apple.SoftwareUpdateAgent",
                                   "apple:com.apple.mdmclient", "apple:com.apple.packagekit"] ? ALLOW
       : DENY)
    : process.signature in ["apple:com.apple.installer", "apple:com.apple.SoftwareUpdateAgent",
                            "apple:com.apple.mdmclient", "apple:com.apple.packagekit"] ? ALLOW
    : DENY
```

### Shadow mode (`CELShadowEvaluator`)

- **Feature flag (owner decision).** A new entry in `FeatureFlagID`, with a `PolicyRepository` setter, an XPC method on `ServiceProtocol`, and a toggle in the app's advanced settings. There is no migration and no seed row. The repository reads a missing row as false. The setter updates the row, or appends it when it is missing, and `saveFeatureFlags` signs the table. The flag ID comes from `uuidgen`. The flag is off by default. The flag lets the owner turn shadow mode off on one machine with no new build. The app shows the toggle, and sends `setCELShadowModeEnabled`, only when opfilter has the same build as the app (see `ServiceBuildCompatibility` below).
- **Compilation.** When opfilter loads or changes the policy, it translates and compiles every FAA rule. A rule that fails parsing, type checking or the cost limit is logged with its UUID and the error, and counted. The failure has no effect on the current engine.
- **Events.** With the flag on, the pipeline submits an event to the shadow stage after it responds, or after it hands the event to the authorization handler, so Touch ID rules are compared too and shadow mode adds no work before `respond` beyond reading the flag. Submission points: the global-allow branch, the hot-path rule branch and the slow path in `FileAuthPipeline`. The hot-path `.noRuleApplies` branch does not submit. The global allowlist does not stop the submission, because the comparison is rules only. Dropped events (`respondToDroppedEvent`) are not submitted. The pipeline does not classify paths for the shadow stage: a global allow and a bundle write arrive without a classification. `CELShadowEvaluator` runs `classifyPaths` on its own queue and skips an event whose classification is `.noRuleApplies`. A skipped event does not count as an evaluation. `CELPolicy` uses the same path patterns, so an event with `.noRuleApplies` cannot give a mismatch.
- **Placement.** The shadow stage runs on its own background queue after the ES response. My call: a separate queue from `PostRespondHandler`, so a slow shadow evaluation does not delay audit log lines or TTY notifications.
- **Same input for both engines.** The shadow stage evaluates both `checkFAAPolicy` (rules only, no global allowlist, no bundle protection) and `CELPolicy` on the same path, process facts and ancestry. The comparison does not use the pipeline's final decision, because that decision includes the global allowlist and bundle protection. The two engines then see identical input, even if the process exits before the shadow stage runs.
- **Ancestry.** The shadow stage reads the process ancestors and the responsible ancestors from `ProcessTree` one time, before it runs either engine. The current engine runs through the existing `checkFAAPolicy(rules:path:secondaryPath:reach:subject:accessKind:)` with a `PolicySubject` that holds that ancestry. This path supports secondary paths and subtree reach, and needs no change to `Shared/FAAPolicy.swift`. The CEL engine receives the same ancestry through lazy providers. The providers count calls, so the laziness tests can check them.
- **Comparison.** Compare the decision kind (`allowed`, `denied`, `requiresAuthorization`, `noRuleApplies`) and the primary matched rule ID only. Do not compare the criterion text or the additional authorization sessions.
- **Record.** For each mismatch, write one `os_log` entry with: rule ID, both decision kinds, operation, access kind, process signature, and the path with the same privacy setting as the current `SLOW-DROP` log line.
- **Bounded work.** The shadow queue has a fixed capacity (`BoundedQueue`). When the queue is full, the stage drops the event and counts the drop. Shadow mode never blocks the pipeline.
- **Mismatch buffer.** opfilter keeps the most recent mismatches in a ring buffer in memory (capacity is the builder's call; 500 is the starting value). Nothing goes to disk. A restart of opfilter clears the buffer.
- **Metrics.** `CELShadowEvaluator` owns its counters in `CELShadowMetrics` (`opfilter/Filter/`): shadow evaluations, shadow mismatches, shadow errors, shadow drops, rules that failed compilation, and total CEL evaluation time in nanoseconds. `PipelineMetrics` does not change. The metrics sampler merges the counters into `PipelineMetricsSnapshot`, the same way as the jail metrics. The CEL differences screen shows the counters. The metrics view does not.

### Differences screen (owner decision: in this work)

**Mismatch record** (`Shared/`, `NSSecureCoding` for XPC, the same way as `AncestorInfo`):

- time, correlation ID
- rule UUID, rule path pattern, rule source
- current decision kind and CEL decision kind (or the CEL error)
- operation, access kind, path, secondary path
- process path and signature, responsible process path and signature (or "unknown")
- the translated CEL source of the rule (applies condition and evaluation), truncated to `CELShadowMismatch.maximumSourceLength` (4,096 Unicode scalars) with a visible truncation marker. The evaluator truncates the sources one time per compiled rule array. A rule that failed to compile has no source in the record, because the compile failure list names the rule.

A second record type holds a rule that failed to compile: the rule UUID, the path pattern, the stage that failed (`parse` for lexer and parser errors, `typeCheck`, or `costLimit`), and the error text. The translator cannot fail. Both records encode the decision kinds and the stage as raw strings and expose them as typed enums.

**XPC** (opt-in stream, the same shape as the metrics stream from #144):

- `ServiceProtocol`: `beginCELShadowStream(withReply:)` and `endCELShadowStream(withReply:)`. On begin, the reply holds the current buffer and the compile failures. The counters arrive in the existing metrics snapshot.
- `ClientProtocol`: `celShadowMismatchRecorded(_:)` for each new mismatch, and `celShadowCompileFailuresUpdated(_:)` after each policy load.
- A `CELShadowMismatchBroadcaster` in `opfilter/XPC/` holds the subscribed clients, next to `MetricsBroadcaster`.
- The app calls the new selectors only when opfilter has the same build as the app (ADR-A11), because an older opfilter invalidates the connection on a selector that it does not know. One type, `ServiceBuildCompatibility` (`unknown`, `sameBuild`, `differentBuild`), holds this check. The jail stream, the CEL shadow stream session and the `setCELShadowModeEnabled` setting use it.

**Screen** (`clearancekit/Monitor/CELShadow/`, my call for the location):

- Visible only when the shadow-mode flag is on.
- Subscribes on appear and unsubscribes on disappear, as `MetricsView` does. Resumes the stream on reconnect while the screen is active.
- Top: the shadow counters (evaluations, mismatches, errors, drops, compile failures) and the mean CEL evaluation time.
- A list of compile failures, each with its rule and error. These rules never produce mismatches, so the list makes them visible.
- A list of mismatches grouped by rule, with a count for each rule. A selected row shows both decisions, the event facts, and the CEL source next to the original `FAARule` fields.
- UI copy follows the product style, not the style of this document.

**Tests:** the broadcaster (subscribe, unsubscribe, replay on begin) and the ring buffer (capacity, order) with fakes. The SwiftUI view is checked by hand, as the repo does for other views.

### Performance

- A benchmark test in `Tests/` evaluates every translated built-in rule and preset against a fixed set of generated events, through `CELCompiledExpression`.
- The benchmark reports evaluations per second and mean and p99 time per evaluation.
- **Target (my call, from "thousands of events per second at a small CPU cost"):** mean at most 2 µs and p99 at most 10 µs per rule evaluation, in a release build on Apple silicon. At 5,000 events per second, 2 µs is 1% of one core.
- **On a miss:** the tree interpreter stays in shadow mode. A new issue adds the bytecode VM (option C) as a second `CELCompiledExpression` conformance. #207 (CEL makes decisions) waits until the target is met. A VM is not part of this work.
- The shadow counters give the same numbers from real events.

## Testing

- **TDD** for each component, one failing assertion at a time.
- **Conformance.** Cases from the public CEL language specification for the chosen subset, written again as Swift Testing cases. No test code is copied.
- **Translator equivalence.** For each built-in rule and each preset: generate subjects that cover each criterion (match, no match, wildcard, missing responsible process, read and write) and expect `CELPolicy` to give the same decision kind and rule ID as `checkFAAPolicy`.
- **Fuzz.** Random and mutated source text into the lexer, the parser and the type checker. Expectation: no crash, and the parser either returns a typed error or an expression within the cost limit.
- **Laziness.** A `FakeAncestryProvider` that counts calls. A rule with no ancestor criteria makes zero calls.
- **Shadow stage.** `CELShadowEvaluator` with fake collaborators: a mismatch writes one record and increments the counter, a full queue drops and counts, and the flag off means no evaluation.

## Left to the builder

- File and type names in the component list, other than the protocol boundary.
- The cost limit value, the source length limit, the nesting depth limit and the shadow queue capacity. The builder sets them from the benchmark and states them in #201.
- The internal layout of the IR and the value enum, within the constraints in "Evaluator design".
- The exact `os_log` format of a mismatch record.
- The ring buffer capacity.
- The layout of the differences screen, within the content listed above.
