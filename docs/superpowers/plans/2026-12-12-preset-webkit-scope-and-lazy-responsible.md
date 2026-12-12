# Preset WebKit scope and lazy responsible lookup — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Keep the WebKit branch in the Safari preset only, remove it from the 2 built-in rules, upgrade beta copies, and make the responsible and ancestry lookups lazy.

**Architecture:** Preset JSON edits plus a second frozen catalog file; generator and upgrade accept several frozen versions per UUID; `PolicySubject` holds memoized lazy values built in the opfilter adapter.

**Tech Stack:** Swift 6, Swift Testing, xcodebuild, `clearancekit-cli`.

**Spec:** `docs/superpowers/specs/2026-12-12-preset-webkit-scope-and-lazy-responsible-design.md`

## Global Constraints

- Work on local `main`; commit signed (`git commit`); never push; never create releases. If `git commit` gives no output for 2 minutes, stop, leave staged, report BLOCKED.
- Rule UUIDs never change. Safari preset rules do not change.
- Expected values in tests are literals (AR-44). Real SQLite for repository tests (AR-28). Shared stays pure (AR-01).
- Full suite: `./scripts/check-test-imports.sh && xcodebuild test -scheme clearancekitTests -destination 'platform=macOS'`.
- Commits end with the Co-Authored-By line from implementer-common.

## Review Focus

- A stored copy from the beta (equals catalog-v1) must upgrade; a user-edited copy must not.
- A WebKit helper with a responsible Notes/Chrome/etc. app must get DENY from the non-Safari presets, and ALLOW only from Safari for Safari's list.
- After the change no non-Safari preset rule reads `responsible`, so WebKit helpers become cacheable for those paths only when no rule (Safari or user) reads `responsible` for them.
- An event with no rule that reads `responsible` must make 0 responsible lookups.
- The hot path must not get slower (benchmark numbers in the commit body).

---

### Task 1: Freeze catalog-v1 and accept several frozen versions

**Files:** Create `Presets/previous/catalog-v1.json`; modify `Shared/CEL/PresetCatalogSwiftWriter.swift`, `Shared/CEL/PresetPreviousCheck.swift`, `cli/CLIGeneratePresetsOptions.swift`, `cli/CLIGeneratePresetsCommand.swift`, `cli/CLIUsage.swift`, the "Generate Preset Catalog" phase in all 3 targets of `clearancekit.xcodeproj/project.xcproj` (script and input-paths), `opfilter/Policy/PolicyRepository.swift` (`PresetCopyUpgrade`, init parameter type), `opfilter/main.swift`; tests `Tests/PresetTranslatedV1Tests.swift`, `Tests/PresetCatalogUpgradeSeamTests.swift`, `Tests/PresetCopyUpgradeTests.swift`, `Tests/CLICommandTests.swift`, `Tests/PresetCatalogSwiftWriterTests.swift`, `Tests/PresetCatalogValidatorTests.swift`, `Tests/PresetCatalogBuildPhaseTests.swift`.

**Produces:** `let previousPresetRuleDefinitions: [UUID: [CELRuleDefinition]]` (versions in `--previous` order: translated-v1 then catalog-v1). `PolicyRepository.init(previousPresetRules: [UUID: [CELRuleDefinition]], currentPresetRules: [UUID: CELRuleDefinition])`.

- [ ] Step 1: write `catalog-v1.json` from the current 48 catalog rules (same format and key order as `translated-v1.json`; encode with `CELRuleJSONCodec`). Test: decoded catalog-v1 equals `builtInPresetCatalog.flatMap(\.rules)` at this commit (literal count 48) — this test is replaced in Task 2 by "each catalog-v1 rule is a version in `previousPresetRuleDefinitions`".
- [ ] Step 2: tests first — upgrade of a copy equal to the second frozen version; no upgrade of an edited copy; a UUID in two files is valid; duplicate UUID in one file still refused; CLI accepts `--previous` twice and refuses zero; writer literal for two versions.
- [ ] Step 3: implement; build phase passes both files; input-paths list both (guard test).
- [ ] Step 4: full suite; commit `feat(presets): freeze catalog-v1 and upgrade from any frozen version (#208)`.

### Task 2: Remove the WebKit branch from the non-Safari presets

**Files:** the 25 non-Safari `Presets/*.json`; `Tests/PresetCatalogEquivalenceTests.swift`; `Tests/PresetCatalogUpgradeSeamTests.swift` (the "differs from frozen" test: Safari rules differ from translated-v1 but equal catalog-v1 — state the expectation per version).

- [ ] Step 1: test changes first: equivalence vs translated-v1 for non-WebKit processes; WebKit helper → DENY for non-Safari rules (any responsible, including null); guard-shape `.never` for 44 rules and `.whenProcessMatches` for the 4 Safari rule UUIDs (literal list); run → RED.
- [ ] Step 2: edit each `evaluate` to the false branch of the guard, unchanged tokens; update JSON test cases (WebKit ALLOW → DENY, keep ≥1 WebKit DENY case per rule); fix descriptions that mention WebKit.
- [ ] Step 3: `clearancekit-cli validate` on the 26 files (exclude order.json); full suite; commit `feat(presets): WebKit helpers only in the Safari preset (#208)`. Body: rule count changed (44), the token-identity check result.

### Task 3: Remove the WebKit branch from the built-in rules

**Files:** `Shared/FAAPolicy.swift` (`builtinStorageEvaluation`, `builtinPAMEvaluation`, their test cases), `Tests/BuiltinCELRulesDecisionTests.swift` (new digest literal), `Tests/BuiltinCELRuleChecksTests.swift`.

- [ ] Step 1: test first: a WebKit helper with ClearanceKit responsible → DENY (storage); with installer responsible → DENY (PAM); `responsibleRead == .never` for both. RED.
- [ ] Step 2: implement; update the digest literal; commit body lists every changed decision. Commit `fix(cel): built-in rules no longer allow WebKit helpers (#208)`.

### Task 4: Lazy responsible and ancestry lookups

**Files:** `Shared/FAAPolicy.swift` (`PolicySubject`), `opfilter/Filter/PolicySubjectFactory.swift`, `opfilter/Filter/FileAuthPipeline.swift`, `Shared/CEL/CELPolicy.swift` / `CELEvaluationContext.swift` (lazy `responsible`), every `PolicySubject(` call site (6 files), tests in `Tests/` (fake process tree with a call counter).

- [ ] Step 1: tests first (pipeline level with a `FakeProcessTree` counting `record(of:)` and `ancestors(of:)`): slow-path event under a rule with no `responsible` read → 0 responsible lookups, 0 responsible-ancestor lookups; same for process ancestors when no rule reads `ancestors`; WebKit event under the Safari rule → exactly 1 responsible record lookup; decisions unchanged. RED.
- [ ] Step 2: `PolicySubject` stores memoized lazy values (a small `final class` box with `OSAllocatedUnfairLock` or a non-shared per-event box — events are evaluated on one thread; justify the choice); adapters build closures; remove eager calls before the decision.
- [ ] Step 3: run `Tests/CELBenchmarkTests.swift` before and after; numbers in the commit body (AR-36). Full suite. Commit `perf(opfilter): load responsible and ancestry only when a rule reads them (#208)`.

### Task 5: Docs

**Files:** spec ("As built"), `Presets/README.md` (WebKit branch only where the app's own data needs it; a new frozen file when a shipped catalog changes), `README.md`, `docs/documentation.html` (line ~566 Safari example still right; add one sentence that other presets do not allow WebKit helpers), ADR-F20 (consequence: frozen file per shipped catalog version), release note text in the workspace.

- [ ] Commit `docs: preset WebKit scope and frozen catalog versions (#208)`.
