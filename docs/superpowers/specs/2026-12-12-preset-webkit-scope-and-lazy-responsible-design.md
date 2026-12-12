# Preset WebKit scope and lazy responsible lookup — design

Status: Approved (owner decisions, 2026-12-12)
Issue: #208 (tracking)

## Intent

1. Every preset rule and both built-in rules allow the 6 Apple WebKit helpers when the responsible process is in the rule's list. This comes from the hidden `defaultResponsibleProcessChecks` default of the old `FAARule`. Only Safari has a clear need for it. Owner decision: keep the WebKit branch in the Safari preset only. Remove it from the other 25 presets and from the 2 built-in rules.
2. opfilter loads the responsible record, the responsible ancestors and the process ancestors for every slow-path event, and the responsible record for every process-level fast-path event, even when no rule reads them. CLAUDE.md requires lazy ancestry lookups. Owner decision: fix it now.

## Non-goals

- No change to the CEL language, the cache gate (`CELResponsibleRead`) or #218 behaviour.
- No change to user rules. A user rule that has a WebKit branch keeps it.
- No change to `FAARuleTranslator` or `defaultResponsibleProcessChecks` (the #207 migration of stored `user_rules` still uses them).

## Part 1: WebKit branch

- In the 25 non-Safari preset files (44 rules), each `evaluate` becomes the false branch of today's guard, unchanged: `process.signature in [...] ? ALLOW : DENY` (or the existing form of that branch). `applies`, `title`, `description` (fix any text that names WebKit), `mitre` and the UUID stay.
- Safari (`safari-data-protection`, 4 rules) does not change.
- Built-in storage rule (`5DCEA92F-…`) and PAM rule (`A5816D31-…`) in `Shared/FAAPolicy.swift`: remove the WebKit branch. The decision digest in `BuiltinCELRulesDecisionTests` changes; the new digest is a literal in the test, and the commit body names the changed decisions (WebKit helper with an allowed responsible process: ALLOW → DENY).
- Test cases in the rule JSON: a WebKit case that expected ALLOW now expects DENY. Each non-Safari rule keeps at least one WebKit DENY case.
- Equivalence tests (`Tests/PresetCatalogEquivalenceTests.swift`): the comparison with `translated-v1` stays for every process that is not a WebKit helper. For a WebKit helper the expected decision of a non-Safari rule is DENY. The guard-shape test expects `.never` for the 44 rules and `.whenProcessMatches` for the 4 Safari rules. The token guard keeps its other checks.

### Upgrade of stored copies

The beta `v5.1.0-beta-6c753e9` ships the current catalog. A stored copy from that beta equals the current catalog, not `translated-v1`. Ruling: freeze the current catalog rules as `Presets/previous/catalog-v1.json` (same format as `translated-v1.json`, the 48 current rules) before the change. The generator accepts `--previous` more than one time. The generated declaration becomes `let previousPresetRuleDefinitions: [UUID: [CELRuleDefinition]]` (all frozen versions of a rule, in file order). `PresetCopyUpgrade` upgrades a stored copy that equals any frozen version and differs from the current rule. `validatePrevious` refuses a duplicate UUID inside one file; the same UUID in two files is correct. The 4 Safari rules equal `catalog-v1`, so they do not upgrade from it.

## Part 2: Lazy lookups

- `PolicySubject` (`Shared/FAAPolicy.swift`) holds the responsible process and both ancestor lists as lazy values: `@Sendable` closures, memoized so each lookup runs at most one time per event.
- `PolicySubjectFactory` builds the closures over `processTree`; `FileAuthPipeline` no longer calls `responsibleRecord(of:)`, `responsibleAncestors(of:)` or `processTree.ancestors(of:)` before the decision on the slow path and the process-level fast path. The event-log path after the response keeps its present behaviour.
- `CELPolicyRequest` already takes ancestry closures (`CELMemoizedAncestry`); `responsible` becomes a lazy value in the same way, and `CELEvaluationContext` calls it only when the evaluation reads `responsible`.
- Domain stays pure (AR-01): the closures are built in the adapter.
- Tests: a fake process tree counts calls. An event that no rule with a `responsible` read matches makes 0 responsible lookups; a WebKit event under the Safari rule makes 1. The measured cost per event before and after (`Tests/CELBenchmarkTests.swift`) is in the commit body (AR-36).

## Approaches considered

- WebKit: Safari only (chosen), none, or evidence per preset from the event log. The owner chose Safari only.
- Upgrade: a second frozen file (chosen) or no upgrade for beta copies (beta users would see "Out of date or edited" on every preset).
- Lazy lookup: memoized closures in `PolicySubject` (chosen, matches CLAUDE.md "Ancestry lookups are lazy"), or a second pass that loads responsible only after a first evaluation (more complex, two evaluations).
