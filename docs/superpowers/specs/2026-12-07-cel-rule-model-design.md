# CEL Rule Model, JSON Rule Format and CEL Enforcement — Design

**Status:** Draft
**Date:** 2026-12-07
**Issue:** #203 (absorbs #205; tracking: #208)

## Intent

#201 built a clean-room CEL engine and ran it in shadow mode next to the current FAA engine (`checkFAAPolicy`). On the owner's machine, shadow mode compared 53,388 events with 0 differences.

This work makes CEL the engine that decides, and lets the owner write rules in CEL:

- The owner writes a rule as JSON in the app and sees opfilter enforce it.
- The owner sees every existing `FAARule` in its JSON (CEL) form.

## Goals

- A CEL rule model with title, description, MITRE ATT&CK technique IDs, an `applies` part (path pattern plus optional CEL condition) and a CEL evaluation expression.
- A JSON rule format, decoded and formatted in the app only.
- User CEL rules stored in a signed table, and MDM CEL rules delivered as plist dictionaries.
- One CEL policy that decides for every rule: translated `FAARule`s plus CEL rules.
- A flag that switches the deciding engine back to `checkFAAPolicy` with no new build.
- The #201 must-fix items for user-written CEL source.

## Non-goals

- The full rule editor (#206). This work adds a minimal JSON screen only.
- Event tags (#202).
- Removal of `checkFAAPolicy` and of `FAARule` storage (#207).
- YAML input. JSON is valid YAML 1.2, so YAML can be added later.
- Cacheability for time-based expressions (#204). The subset has no time functions.

## Anti-goals

- Parsing of user-written rule text inside opfilter. opfilter receives the typed `CELRuleDefinition` through the existing XPC payload path (`XPCPayloadDecoder`, a `Codable` value the app encodes), and typed plist values from MDM.
- A CEL decision that differs from `checkFAAPolicy` for an existing `FAARule`.
- A user rule that the app accepts and opfilter then rejects. (MDM rules and presets are not saved through the app; one that fails to compile fails closed and is listed as a compile failure.)
- A trap in opfilter on any CEL source a user can save.

## Constraints

- ADR-O09: no third-party dependency. `JSONDecoder`, `JSONEncoder` and `JSONSerialization` are Foundation and are allowed.
- JSON decoding and formatting code lives in `clearancekit/` (app target only). `Shared/` compiles into opfilter, so no JSON rule code goes there.
- The CEL compiler (`Shared/CEL/`) runs in both the app (to check a rule before save) and opfilter (to enforce).
- Existing `user_rules` signatures must still verify. `user_rules` does not change.
- ADR-A11: every new XPC selector is sent only when the app and opfilter are the same build (`ServiceBuildCompatibility`).
- Rule UUIDs: the app creates a new user rule's UUID with `UUID()`. Built-in rules shipped in code use `uuidgen`.

## Performance

The #201 benchmark met the per-rule evaluation target (mean 1.08 µs, p99 2.42 µs), so no bytecode VM is needed before CEL decides. The ~200 µs per decision on the owner's machine is mostly `pathIsProtected`, which both engines pay; that is a separate fix.

**As built:** the glob matchers (`pathIsProtected`, `pathContainsProtectedPaths`, `globMatches` in `Shared/FAAPolicy.swift`) do not use recursion. A table walk bounds the work to O(path components × pattern components) component checks, and O(component length × pattern length) character checks for each component. Before this change, the pattern `/**/**/**/**/**/**/**/**/nomatch` against a 24-component path took 2.88 s for one call (`swiftc -O`). The results are the same as the old recursive matchers (`Tests/GlobMatcherEquivalenceTests.swift`). This fix applies to `FAARule` paths and CEL paths. Each compiled `CELRule` also stores `readsAncestors` and `readsResponsible` when the rule is built, so the AUTH path does not build an analysis array for each applying rule.

## Decisions taken with the owner

| Decision | Choice |
|---|---|
| Rule format | JSON, not YAML. #205 merged into #203. |
| Where JSON is parsed | App only. opfilter receives typed data. |
| How CEL is enforced | **One engine.** opfilter translates every `FAARule` to CEL, adds the CEL rules, and decides every event with one `CELPolicy`. |
| Engine switch | Flag "CEL engine decides", **on by default**. Off → `checkFAAPolicy` decides as today. |
| When CEL cannot decide | **Fail closed.** A rule that fails to compile in opfilter denies every access its `applies.path` covers. An evaluation error denies. |
| Directory moves below `**` | Not in the rule format. New CEL rules always check them. Translated legacy `FAARule`s keep their stored behaviour. |

## Approaches considered

### Rule format

| Option | Trade-off |
|---|---|
| Clean-room YAML parser | Readable multi-line CEL and comments. A full parser, limits and fuzzing to build and maintain. |
| **JSON with Foundation** | No parser to write. CEL strings need single quotes and the editor must show multi-line fields. Valid YAML 1.2, so YAML can come later. **Chosen.** |

### Enforcement

| Option | Trade-off |
|---|---|
| **A. One CEL policy for all rules** | One meaning for "most specific rule wins". Moves most of #207 forward; shadow mode gave evidence. **Chosen.** |
| B. Two engines, decisions combined | Old path untouched, but rule specificity breaks across the two sets. |

### Failure behaviour

| Option | Trade-off |
|---|---|
| Fall back per rule to the old engine | Errors never open a path; two engines stay in the decision path. |
| **Fail closed** | Simplest; one bad rule can block a directory. App-side compile before save keeps user rules from failing in opfilter. **Chosen.** |
| Fail open | Errors silently remove protection. |

## Design

### Rule model

`Shared/CEL/CELRuleDefinition.swift` (new) — the stored, transport form of a CEL rule. Pure value type, `Sendable`, `Equatable`.

| Field | Type | Notes |
|---|---|---|
| `id` | `UUID` | Stable. |
| `title` | `String` | Required, not empty. |
| `ruleDescription` | `String` | Optional in JSON (`description`), empty string when absent. |
| `mitreTechniqueIDs` | `[MITRETechniqueID]` | `T` + 4 digits, optional `.` + 3 digits. Empty array allowed. |
| `appliesPath` | `String` | Existing path pattern syntax (`*`, `**`, `?`). Absolute and not empty. One trailing `/` is valid (`/etc/ssh/`); `/` alone and an empty component before the end (`//`) are not. |
| `appliesCondition` | `String?` | CEL source, boolean result. |
| `evaluation` | `String` | CEL source, decision result. |
| `authorizationSessionDuration` | `TimeInterval` | Default 300. Used when the result is `REQUIRE_AUTHORIZATION`. |

`source` (`RuleSource`: user, mdm, builtin) is set by the store, not by the definition.

**As built:** `appliesConditionIssue: CELAppliesConditionIssue?` (case `notText`) is set only by the MDM parser when `AppliesWhen` is present but is not a string. It is encoded only when present, so stored user rows and their signatures do not change. A definition with an issue fails to compile with `CELRuleCompileError.appliesConditionIssue` and fails closed.

### JSON format (app only)

```json
{
  "id": "B0267342-C6B1-4348-8412-C188DF765752",
  "title": "Protect PAM configuration",
  "description": "Only Apple installers may change /etc/pam.d.",
  "mitre": ["T1556.003"],
  "applies": {
    "path": "/etc/pam.d",
    "when": "access == WRITE"
  },
  "evaluate": "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY",
  "authorizationSessionSeconds": 300
}
```

- The user-facing JSON (field names `description`, `mitre`, `applies.when`, `evaluate`, `authorizationSessionSeconds`) is parsed only by the codec below. It is a different format from the internal `Codable` encoding used for XPC and storage.
- One rule per document. The minimal screen edits one rule.
- `clearancekit/Configure/CELRules/CELRuleJSONCodec.swift` (new):
  - `decode(_ text: String) -> Result<CELRuleDefinition, CELRuleJSONError>`
  - `encode(_ definition: CELRuleDefinition) -> Result<String, CELRuleJSONError>` (`.prettyPrinted`, `.sortedKeys`, `.withoutEscapingSlashes`). A definition that does not encode (for example a session length that is not finite, from MDM) gives `.failure`; Edit and View as JSON show it.
  - Input limits: `decode` rejects a document larger than 64 KiB (65,536 bytes), then runs an iterative nesting-depth check (limit 32) before `JSONSerialization`, because `JSONSerialization` recurses and failed on deep nesting.
- Strict check before decode: walk the `JSONSerialization` object; reject unknown keys and duplicate keys. Duplicate detection needs a scan of the raw text per object, because `JSONSerialization` keeps one value per key; the builder chooses the method.
- `CELRuleJSONError` cases: `syntax(line:column:message:)`, `unknownKey(path:)`, `duplicateKey(path:)`, `missingField(path:)`, `wrongType(path:expected:)`, `invalidValue(path:reason:)`, `celError(field:CELError)`. A path looks like `applies.when`.
- After JSON decode, the codec compiles `applies.when` (expecting `.bool`) and `evaluate` (expecting `.decision`) with `CELCompiler`, and validates `applies.path` with a new shared validator (`Shared/`, used by the codec and by opfilter on save): absolute path, not empty, no empty component before the end. One trailing `/` is valid, because `pathIsProtected` accepts it and a shipped preset uses `/etc/ssh/`. There is no existing shared path validator. Any error is returned with its field.

### Translated FAA rules as JSON (read-only)

- `FAARuleTranslator` already produces CEL source. The app builds a `CELRuleDefinition` for display: `title` = the rule's path pattern (existing rules have no title), empty description and MITRE, `appliesPath` = `protectedPathPrefix`, `appliesCondition` and `evaluation` from the translator, session duration from the rule.
- A legacy rule whose `doubleStarParentMatching` is `.stopAtDoubleStar` shows a note: "Moves of directories below `**` are not checked (legacy rule)." The JSON view never shows the field.

### Storage (opfilter)

- New table `user_cel_rules` through a new migration. The migration creates an empty table only; no seed rows, so no signed table changes during upgrade.
- `CELRuleDefinition` is `Codable` with its own `CodingKeys` (separate from the user-facing JSON names). Rows store the definition, and the table is signed with the existing `canonicalJSON(_:id:)` over the decoded rows.
- Signed through the existing `loadSignedTable` / `canonicalJSON(_:id:)` helpers, the same as other user tables.
- **Suspect table (my call):** same as suspect `user_rules` today (`SuspectRuleLockdown`): each suspect CEL rule is enforced in locked-down form, a deny-all rule on its `appliesPath` with no applies condition, until the GUI resolves the signature issue. The path stays protected. **Exception:** a suspect CEL rule whose `appliesPath` is not valid is listed as not enforced, never as deny-all, because a deny-all rule on an empty or invalid pattern denies far more than the rule names.
- **As built:** a `user_cel_rules` row that does not decode makes the whole table suspect (fail closed), so the user sees the signature issue prompt.
- **As built:** opfilter rejects a user CEL rule save whose `authorizationSessionDuration` is not finite or not greater than zero (`CELRuleSaveResult.invalidAuthorizationSessionDuration`), before any encode. When the user approves a signature issue, each suspect CEL row passes the same save check; a row that fails is dropped and logged.
- `PolicyRepository` gains `userCELRules`, `managedCELRules`, add/update/remove, and includes them in the policy snapshot.

### MDM

- New managed key `CELRules`: array of dictionaries with keys `ID`, `Title`, `Description`, `MITRE`, `AppliesPath`, `AppliesWhen`, `Evaluate`, `AuthorizationSessionSeconds`.
- `opfilter/Policy/ManagedCELRuleParser.swift` + `ManagedCELRuleLoader.swift`, same pattern as `ManagedPolicyParser`. A dictionary with a missing required key is skipped and logged. `ID` absent → `uuidV5` of `AppliesPath` + `Title`.
- **As built:**
  - An `AppliesPath` string that is not a valid pattern is kept. The policy builder lists the rule as a compile failure that is not enforced, the same as a user rule. It never becomes a deny-all rule.
  - An `AppliesWhen` value that is present but not a string (for example a number or an array) fails closed: the rule denies every access on its `AppliesPath` and is listed as a compile failure, the same as a CEL compile error.
  - Duplicate MDM CEL rule IDs are both enforced. There is no de-duplication, the same as managed `FAARule`s; enforcing both is never less restrictive.
  - `AuthorizationSessionSeconds` that is not a finite number greater than zero gives 300.
- **As built:** managed key `CELEngineDecides` (boolean, `ManagedCELEngineDecidesParser.swift` + `ManagedCELEngineDecidesLoader.swift`). `true` locks the CEL engine on: `PolicyRepository.celEngineDecides` is `true` whatever the stored flag says, and `setCELEngineDecides(false)` returns `.refusedByManagedSetting` and saves nothing. `false`, a value that is not a plist boolean, and an absent key leave the stored flag in force; a profile can only lock the engine on. `requestResync` reloads the key. The lock travels to the app as `CELRuleListState.celEngineManagement` (`userSetting` or `lockedOnByProfile`).

### XPC

- `ServiceProtocol`: `addCELRule(_ definition: NSData, withReply: (CELRuleSaveOutcome) -> Void)`, `updateCELRule`, `removeCELRule(_ id: NSUUID, …)`. `NSData` holds the `Codable` encoding of `CELRuleDefinition`, decoded in opfilter with `XPCPayloadDecoder`, the same as `addRule` does for `FAARule` today.
- opfilter compiles the definition before it stores it. A compile failure returns the error to the app and stores nothing. This is the second check after the app's own check; it guards against an older or modified app.
- opfilter cannot know the app's build, so it never pushes a new selector unasked (ADR-A11). The app subscribes after its same-build check: `beginCELRuleStream(withReply: (CELRuleListState) -> Void)` replies with the current user and MDM CEL rules; after that opfilter pushes `celRulesUpdated(_:)` to subscribed clients only, the same pattern as `beginCELShadowStream`.
- The app calls every new selector only when `ServiceBuildCompatibility` is `.sameBuild`.
- **Saving a CEL rule requires Touch ID**, the same as saving an `FAARule` (`PolicyStore` pattern), and passes through `AllowRiskGate` (see "Allow-risk checks for CEL rules").
- opfilter also compiles every **user `FAARule`** save (from the app and from MCP) through `FAARuleTranslator.compile` in `PolicyRepository`, and rejects a save that fails. This keeps a user `FAARule` from turning into a deny-all rule under fail closed.
- **As built:** `updateRule` of an `FAARule` with an unknown ID (`RuleSaveResult.ruleNotFound`) replies `true`, the same as before the compile gate (existing behaviour).

### Enforcement

- New flag `FeatureFlagID.celEngineDecides` (UUID from `uuidgen`), name `cel_engine_decides`. A missing row reads **true**. Fail-closed value for a suspect `feature_flags` table: **true** (CEL decides; the owner chose CEL as the default). No migration seeds it.
- New domain function in `Shared/CEL/` that builds the deciding policy, compiled once per policy change, off the AUTH path. **Rule order (my call)**, which sets the tie-break at equal specificity: rules **with** an applies condition come first, the same as `checkFAAPolicy` puts `enforceOnWriteOnly` rules first. Within each group, the tier order is built-in `FAARule`s → MDM `FAARule`s → MDM CEL rules → user `FAARule`s (including presets) → user CEL rules. So at equal specificity a user rule with an applies condition comes before an MDM rule without one.
- **Compile failure in opfilter (fail closed):** the rule enters the policy as a deny-all rule for its `appliesPath` with no applies condition. It is listed as a compile failure on the CEL screen.
- **Evaluation error at AUTH time (fail closed):** `CELPolicyDecision.failed` maps to a deny.
- `FileAuthPipeline` decides with `CELPolicy` when the flag is on and with `checkFAAPolicy` when it is off. The global allowlist and the ancestor allowlist checks in `evaluateAccess` stay in front of both engines, unchanged.
- **Hot path or slow path:** `classifyPaths` today asks `FAARule.requiresAncestry`. With CEL deciding, a rule needs the slow path when its `CELAnalysis` reads process or responsible ancestors. The classification uses the analysis of the compiled rules.
- **Engine toggle:** turning "CEL engine decides" OFF needs Touch ID, because it stops enforcement of every CEL rule. Turning it ON does not. The managed key `CELEngineDecides` locks it on (see MDM).
- **Cache:** rule-decided allows are never cached today (`respond(_, false)`); only `globallyAllowed` and `noRuleApplies` allows can be cached, gated by `cachesAllowResponse` and by "no rule checks the responsible process of this process" (`FileAuthPipeline.swift` ~349-358). With CEL deciding:
  - The gate keeps using `FAARule.checksResponsibleProcess` over the `FAARule`s, unchanged. The deciding policy keeps the source `FAARule`s next to their translated `CELRule`s for this.
  - **My call:** if any MDM or user CEL rule's `CELAnalysis` reads `responsible`, the gate returns "do not cache" for every process. Cost: fewer ES cache hits while such a rule exists. A user CEL rule cannot name a per-process responsible check list, so this is the only safe answer. This also applies to a globally allowed event.
  - **As built:** a false applies condition gives `noRuleApplies` with an allow that is **not** cached. The condition can read the access kind, and ES caches an allow per process and file, so a cached read allow under `access == WRITE` would let a later write skip the rule.
- **ES mute and inversion:** `PathMuteController` takes path patterns from the deciding rule set. CEL rule `appliesPath`s are added to the patterns.
- **Shadow mode** keeps comparing the two engines. When CEL decides, the shadow side is `checkFAAPolicy` over the `FAARule`s only; events on CEL-only rules have no comparison and are counted as "CEL only".

### Decision details CEL must supply

`PolicyDecision` cases carry `ruleName`, `matchedCriterion` and `checkedProcess` (used by the audit log, TTY notices and Touch ID).

- `ruleName`: the rule's `appliesPath` (translated rules: the path pattern, as today). **My call:** `AuthorizationGate` keys Touch ID sessions on `ruleName` and shows it as the protected path in the prompt; titles are not unique and can change, so they must not key a session. The title is shown in the audit entry and the app, not used as a key.
- `matchedCriterion`: the text `"CEL: <title>"`. The criterion text is not compared by shadow mode.
- `checkedProcess`: the interpreter records whether the taken branch read `responsible`: it read a field of a known `responsible` → `.responsible(facts)`; it compared `responsible == null` and took the null branch → `.unknownResponsible`; otherwise `.itself`. For translated rules this equals today's choice, because the translator reads `responsible` only on the responsible branch. A `REQUIRE_AUTHORIZATION` result uses this for the Touch ID subject.
- **As built:** a `REQUIRE_AUTHORIZATION` result whose checked process is `.unknownResponsible` becomes a deny (`"CEL: <title>: known responsible process required"`), because Touch ID must not be offered for an unknown process. The checked process is recorded from the applies condition and the evaluation together, so this also applies when only the applies condition read a null `responsible`.
- `additionalSessions`: `CELPolicy`'s combine step must keep the Touch ID sessions of both decisions, as `requiringSessions(of:)` does in `moreRestrictiveDecision` ("one Touch ID approval must not cover a rule that it does not name"). #201 shadow mode never compared sessions, so this needs its own equivalence tests (secondary path and subtree cases with two `REQUIRE_AUTHORIZATION` rules).
- `sessionDuration`: the rule's `authorizationSessionDuration`.

### #201 must-fix items

1. `CELTypeChecker` value-stack reads (`popValue`, `topType`, `belowTopType`, `activeLoops.removeLast()`) return a typed `CELError.internalInvariant(String)` in place of a trap.
2. `CELTreeInterpreter`: `Array(repeating:count:)` with a negative `loopSlotCount` returns a failure, not a trap.
3. String semantics: **keep Swift `String` semantics** (canonical equivalence). Reason: `pathIsProtected` and `checkFAAPolicy` use them, and paths that differ only in Unicode normalisation must match the same way in path patterns and in CEL. This is a documented deviation from the CEL spec.
4. `Int64.min` literal: the parser folds `-` followed by an integer literal into one negative literal, so `-9223372036854775808` is valid.

### Allow-risk checks for CEL rules (owner decision: build in #203, probe evaluation)

Saving an `FAARule` passes through `AllowRiskGate`, which reads `allowRisk(for: FAARule)` (`Shared/AllowRisk.swift`). A CEL rule gets the same warnings from a new `allowRisk(for: CELRuleDefinition)` that returns the existing `AllowRisk` cases, so `AllowRiskGate` shows them with no change.

**As built:** `AllowRisk` gained `.tooManyIdentitiesToCheck` (subject text "too many process identities for the risk check to test"; the app asks "Save a rule that could not be checked?"). The probes test at most 64 identities (`maximumProbeIdentities`); a rule with more returns this case, never a silent `.noKnownRisk`. Identities come from the string constants of the applies condition and of the evaluation. A Spotlight path identity uses team `apple` and signing ID `com.apple.<name>` (the reverse of `spotlightIndexerBinaryNames`). An identity allowed by process path counts as a responsible process for `.responsibleProcessAllow`, because an app allowed by path is a real responsible process for WebKit services.

**Method: probe evaluation.** Compile the rule, then evaluate it with the real CEL engine against a fixed set of risky test identities. A rule has a risk when it returns `ALLOW` or `REQUIRE_AUTHORIZATION` for the matching identity. This checks what the rule does, not how its source is written.

| `AllowRisk` case | Test identity |
|---|---|
| `.spotlightIndexer` | each entry of `spotlightIndexerSigningIDs` as an Apple process (`team_id` `apple`), and each `spotlightIndexerBinaryNames` entry as a process path |
| `.webKitService` | each entry of `defaultResponsibleProcessChecks` as the process, with a known, unrelated responsible process |
| `.responsibleProcessAllow` | a WebKit service as the process, with a responsible process whose identity the rule allows |
| `.broadResponsibleProcessCheck` | an unsigned, unknown process (empty team and signing ID, unknown path) whose responsible process, or one ancestor, is an identity the rule allows |
| `.signingIDFromAnyTeam` | for each signing ID that appears as a string constant in the rule, a process with that signing ID and an empty team ID |

- **Identities "the rule allows"** come from the string constants in the compiled constant pool (`CELConstantPool`): values of the form `team:signing`, team IDs and signing IDs. If none are found, the probes that need one are skipped.
- **Probe event:** a concrete path built from `appliesPath` (each `*`, `?` and `**` component replaced by a fixed name), operation `open`, run once with `READ` and once with `WRITE`. The applies condition is evaluated first; a probe where it is false does not count.
- **Order of results:** the first risk found in the table order above is returned, the same priority as `allowRisk(for: FAARule)`. `.noKnownRisk` when no probe is allowed.
- **Placement:** `Shared/CEL/CELAllowRisk.swift` (pure domain code, no I/O). The app calls it before save in the JSON screen. **As built:** no MCP CEL tools were built, so the JSON screen is the only caller in the app. The MDM loader logs each managed CEL rule with a risk.
- **Limits:** a risk with no test identity is not found, which is also true of the existing checks. Probes run at save time only.
- **Tests:** for each case, a CEL rule written two different ways (for example `signature in ['X:Y']` and `team_id == 'X' && signing_id == 'Y'`) gives the same risk; a translated `FAARule` gives the same `AllowRisk` from `allowRisk(for: CELRuleDefinition)` as from `allowRisk(for: FAARule)` for the existing `AllowRiskTests` fixtures.

### App

- Policy area gains a "CEL rules" list: user and MDM CEL rules, each with title, MITRE IDs, path, and an "enforced"/"not enforced" badge (not enforced when the flag is off).
- "New rule" and "Edit" open a minimal JSON screen: a monospaced text area, a "Check" action that runs `CELRuleJSONCodec.decode` and shows errors with their path or line and column, and "Save" enabled only after a clean check.
- Every existing `FAARule` row gains a "View as JSON" action that shows the translated JSON read-only.
- Advanced settings: a "CEL engine decides" toggle (on by default), gated by `ServiceBuildCompatibility`. **As built:** turning it off needs Touch ID. When a profile sets `CELEngineDecides` to `true`, the toggle is disabled and the app says that the organization manages the setting.
- UI copy is product copy.

## Testing

- TDD for each component.
- Codec: unknown key, duplicate key, missing field, wrong type, invalid MITRE ID, CEL compile errors in each field, path errors, round trip encode → decode → equal, single-quoted CEL strings.
- Storage: round trip; a changed row fails signature verification; upgrade test from the previous schema.
- Enforcement equivalence: re-use the #201 equivalence scenario set; with the flag on, the pipeline decision equals the decision with the flag off for every `FAARule` scenario.
- CEL-only rules: allow, deny, require-authorization (process and responsible subjects), applies condition false, compile failure → deny-all, evaluation error → deny.
- Classification: a CEL rule that reads ancestors goes to the slow path.
- Cache gate: with an MDM or user CEL rule that reads `responsible`, no allow is cached; without one, the gate equals today's.
- Rule order: an MDM CEL rule wins over a user `FAARule` at equal specificity.
- Sessions: secondary-path and subtree cases with two `REQUIRE_AUTHORIZATION` rules keep both sessions, equal to `checkFAAPolicy`.
- Suspect `user_cel_rules`: rules are enforced locked down.
- A user `FAARule` save that fails CEL compile is rejected.
- Mute set includes CEL rule paths.
- MDM parser: all keys, missing required key skipped, ID derivation, an invalid `AppliesPath` listed as not enforced, an `AppliesWhen` that is not text fails closed.
- Managed `CELEngineDecides`: `true` with a stored `false` → CEL decides; set false refused and nothing saved; key absent → stored value; resync reads a changed key.
- Glob matchers: an equivalence corpus against the old recursive matchers, and a timing bound for repeated `**` and `*`.
- Fuzz the codec with random and mutated JSON: no crash, typed errors only.
- Must-fix items: each trap path has a test that now gets a typed error.

## Left to the builder

- File and type names other than those named above.
- The duplicate-key detection method.
- The layout of the CEL rules list and the JSON screen.
