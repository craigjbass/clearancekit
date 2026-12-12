# CEL Preset Catalog Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every built-in preset is a JSON file of hand-written CEL rule definitions with descriptions, MITRE IDs and test cases; a Swift tool checks the files in the build and writes the catalog as Swift; opfilter upgrades unchanged stored preset copies.

**Architecture:** The check and Swift-writing logic is domain code in `Shared/CEL/`. A thin command-line adapter (`cli/`, target `clearancekit-cli`) reads files, prints findings and sets the exit code. A script phase in the `clearancekit`, `opfilter` and `clearancekitTests` targets runs the tool, so a fault fails the build. `PolicyRepository` upgrades stored copies in one signed transaction.

**Tech Stack:** Swift 5 mode, Swift Testing, Xcode folder-based project (`clearancekit.xcodeproj/project.xcproj`), SQLite (opfilter).

**Spec:** `docs/superpowers/specs/2026-12-12-cel-preset-catalog-design.md`

## Global Constraints

- Read `CLAUDE.md` and `docs/architecture-rules.md` (AR-01 to AR-56, all mandatory) before each task. Cite AR IDs in commit bodies.
- Work on `main`. Commit locally. Do not push. The controller pushes at the end, after the owner says so.
- Build and test: `./scripts/check-test-imports.sh && xcodebuild test -scheme clearancekitTests -destination 'platform=macOS'`. A file in `Tests/` never imports `clearancekit` or `uk_craigbass_clearancekit_opfilter`.
- Preset folder: `Presets/` at the repository root. One file per preset: `Presets/<preset id>.json`. Order list: `Presets/order.json` (JSON array of preset IDs). Frozen file: `Presets/previous/translated-v1.json`.
- Preset file keys: `schemaVersion` (must be `1`), `id`, `appName`, `appBundlePath` (string or `null`), `description`, `symbolName` (string or `null`), `isExperimental`, `rules` (array of CEL rule JSON objects in the `CELRuleJSONCodec` format, unchanged).
- Tool target name: `clearancekit-cli`. Adapter folder: `cli/`. Commands: `validate <file>...` and `generate-presets --presets <dir> --previous <file> --output <swift file>`.
- Exit codes: `0` valid, `1` a file failed, `2` usage or I/O error.
- Error line form: `<path>:<line>: error: <text>`. When the fault is in a rule, the text starts with the rule ID: `<path>:<line>: error: rule <UUID>: <text>`.
- Script phase name: `Generate Preset Catalog`. Output: `$(DERIVED_FILE_DIR)/PresetCatalog.generated.swift`. Write the output only when its content changes.
- Generated declarations: `let builtInPresetCatalog: [PresetDefinition]` (in `order.json` order) and `let previousPresetRuleDefinitions: [UUID: CELRuleDefinition]`.
- Checks per preset rule, each fails the build: (1) decodes with `CELRuleJSONCodec`; (2) `CELRuleDefinitionCompiler.compile(_:source:)` succeeds; (3) `applies.path` passes `PathPatternValidator`; (4) `title` and `description` not blank; (5) `mitre` has ≥ 1 ID, each in `MITRETechniqueCatalog` with status `.active` (not `.deprecated`, not `.revoked`); (6) `tests` has ≥ 1 case expecting `deny` and ≥ 1 case expecting `allow` or `notApplicable`, and every case gives `.passed` from `CELRuleTestRunner`; (7) the UUID is unique across all presets and is not a `builtinCELRules` UUID; (8) preset `id` unique; plus: `order.json` lists each preset file exactly once.
- Every preset rule keeps its UUID, title and `doubleStarParentMatching`, and makes the same decisions as `FAARuleTranslator.definition(for:)` of today's `FAARule`. Keep the #218 guard shape (`c ? a : b`, `c` reads only process fields).
- Upgrade outcome: `enum PresetCopyUpgradeOutcome: Equatable { case nothingToUpgrade; case upgraded(count: Int); case waitingForSignatureResolution; case failed }`.
- Built-in storage rule `5DCEA92F-…` gets MITRE `T1562.001`.
- No run-time parse of preset JSON. No AppKit, SwiftUI or SQLite import in `Shared/` or `cli/`.
- Write all text (commits, docs, comments) per CLAUDE.md "How to write". Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A stored preset copy that equals an older release's definition (not `translated-v1`) or was edited: the upgrade leaves it unchanged and the app shows "Out of date or edited". Test in Task 7.
2. A hand-written preset rule that allows a process the translated rule denied (for example a WebKit service with an unknown or `null` responsible process): the equivalence matrix fails. Test in Task 5.
3. A build with no change to `Presets/` does not rewrite `PresetCatalog.generated.swift`. Test in Task 3 (writer is deterministic: same input, byte-equal output) and a manual check in Task 6.
4. A preset file with a fault that the codec reports without a line (for example a missing top-level key): the error still names the file, with line `1`. Test in Task 3.
5. A second start after a successful upgrade changes nothing and writes nothing. Test in Task 7.

---

### Task 1: Move the rule JSON codec and MITRE catalog to `Shared/CEL/`

**Files:**
- Move (git mv, no content change): `clearancekit/Configure/CELRules/CELRuleJSONCodec.swift`, `CELRuleJSONError.swift`, `CELRuleJSONKeyScanner.swift`, `MITRETechniqueCatalog.swift`, `MITRETechniqueCatalogData.swift` → `Shared/CEL/`
- Modify: `clearancekit.xcodeproj/project.xcproj` only if a membership exception names a moved file; `scripts/generate-mitre-technique-catalog.py` usage text and any doc that names the old path.

**Interfaces:**
- Produces: the same types, now compiled into `clearancekit`, `opfilter`, `clearancekitTests` (and later `clearancekit-cli`).

- [ ] **Step 1:** `git mv` the 5 files. Check each has only `import Foundation`.
- [ ] **Step 2:** Run the build and test command. Expected: `** TEST SUCCEEDED **`, and `xcodebuild build -scheme opfilter` gives `** BUILD SUCCEEDED **` (opfilter now compiles these files).
- [ ] **Step 3:** Commit `refactor: move the CEL rule JSON codec and MITRE catalog to Shared (#216)`. Body lists every consumer of the moved types (AR-55).

### Task 2: Freeze today's translated preset definitions

**Files:**
- Create: `Presets/previous/translated-v1.json`, `Tests/PresetTranslatedV1Tests.swift`

**Interfaces:**
- Consumes: `builtInPresets`, `CELRuleJSONCodec.encode(_:)`.
- Produces: `translated-v1.json`: a JSON array; each item is the `CELRuleJSONCodec.encode` object of one preset rule, in `builtInPresets` order then rule order. 48 items.

- [ ] **Step 1: Write the pin test** `"translated-v1 equals today's translated preset rules"`: decode every item of `Presets/previous/translated-v1.json` (read with `#filePath`-relative URL) with `CELRuleJSONCodec.decode`, and `#expect(decoded == builtInPresets.flatMap(\.rules))`. Also `#expect(decoded.count == 48)`.
- [ ] **Step 2:** Run it. Expected: FAIL (file missing).
- [ ] **Step 3:** Write the file with a one-off test or script that encodes `builtInPresets.flatMap(\.rules)`. Do not commit the one-off code.
- [ ] **Step 4:** Run the test. Expected: PASS.
- [ ] **Step 5:** Commit `test: freeze the translated preset rule definitions (#208)`.

### Task 3: Preset catalog domain: decode, check, write Swift

**Files:**
- Create in `Shared/CEL/`: `PresetDefinition.swift`, `PresetFile.swift`, `PresetCatalogValidator.swift`, `PresetCatalogFinding.swift`, `PresetCatalogSwiftWriter.swift`
- Create: `Tests/PresetCatalogValidatorTests.swift`, `Tests/PresetCatalogSwiftWriterTests.swift`, fixtures inline in the tests as string literals

**Interfaces:**
- Produces:
  - `struct PresetDefinition: Equatable, Sendable { let id: String; let appName: String; let appBundlePath: String?; let description: String; let symbolName: String?; let isExperimental: Bool; let rules: [CELRuleDefinition] }`
  - `struct PresetSourceFile: Equatable, Sendable { let path: String; let text: String }`
  - `struct PresetCatalogFinding: Equatable, Sendable { let path: String; let line: Int; let ruleID: UUID?; let text: String; var formatted: String }` — `formatted` gives the Global Constraints error line form.
  - `enum PresetCatalogValidation: Equatable { case valid([PresetDefinition]); case invalid([PresetCatalogFinding]) }`
  - `enum PresetCatalogValidator { static func validate(presets: [PresetSourceFile], order: PresetSourceFile) -> PresetCatalogValidation; static func validateRuleFile(_ file: PresetSourceFile) -> [PresetCatalogFinding]; static func validatePresetFile(_ file: PresetSourceFile) -> [PresetCatalogFinding] }` — `validate` returns presets in `order.json` order; it collects every finding before it returns (no stop at the first).
  - `enum PresetCatalogSwiftWriter { static func source(catalog: [PresetDefinition], previous: [CELRuleDefinition]) -> String }` — Swift source with the two Global Constraints declarations, built only from `CELRuleDefinition`, `CELRuleTestCase` and related initialisers (no JSON, no decode call). String values are written as escaped Swift string literals. Deterministic: same input gives byte-equal output.

- [ ] **Step 1: Write failing tests**, one `@Test` per check, each with a fixture that breaks only that check and a literal expected `formatted` line (AR-44). Names: `"a JSON syntax fault names the file and line"`, `"schemaVersion other than 1 is refused"`, `"a missing top-level key names line 1"`, `"a CEL compile error names the rule"`, `"an invalid applies.path is refused"`, `"a blank description is refused"`, `"a blank title is refused"`, `"an empty mitre list is refused"`, `"an unknown MITRE ID is refused"`, `"a deprecated MITRE ID is refused"`, `"a rule with no deny test is refused"`, `"a rule with only deny tests is refused"`, `"a failed test case names the case"`, `"a duplicate rule UUID across presets is refused"`, `"a builtin rule UUID is refused"`, `"a duplicate preset id is refused"`, `"order.json missing a preset is refused"`, `"order.json naming an unknown preset is refused"`, `"all findings are reported, not only the first"`, `"a valid catalog returns presets in order.json order"`, `"a write-only rule with a notApplicable read test passes"`.
- [ ] **Step 2:** Writer tests: `"writer output for a one-rule catalog is exact"` (literal expected source for a small fixture), `"writer output is byte-equal for equal input"`, `"writer escapes quotes, backslashes and newlines in strings"`.
- [ ] **Step 3:** Run. Expected: FAIL (types missing).
- [ ] **Step 4:** Implement the types. Use `CELRuleJSONCodec` for each rule object, `CELRuleDefinitionCompiler.compile(_:source: .user)`, `PathPatternValidator`, `MITRETechniqueCatalog.technique(for:)`, `CELRuleTestRunner.run(_:against:)`, and `builtinCELRules` IDs. Use `CELRuleJSONCodec.lineAndColumn(ofUTF8Offset:in:)` for lines. Preset-level keys decode through a `Codable` struct; each `rules` item is re-encoded to text and passed to the codec, so the codec stays the one rule decoder.
- [ ] **Step 5:** Run. Expected: PASS.
- [ ] **Step 6:** Commit `feat(cel): preset catalog checks and Swift writer (#208)`.

### Task 4: `clearancekit-cli` target

**Files:**
- Create: `cli/main.swift`, `cli/CLICommand.swift`, `Tests/CLICommandTests.swift`
- Modify: `clearancekit.xcodeproj/project.xcproj` (new `tool` target `clearancekit-cli`: compiles `Shared/` and `cli/`; `cli/` also in `clearancekitTests` membership except `cli/main.swift`)

**Interfaces:**
- Consumes: Task 3 `PresetCatalogValidator`, `PresetCatalogSwiftWriter`.
- Produces:
  - `protocol CLIFileSystem { func read(_ path: String) throws -> String; func list(_ directory: String) throws -> [String]; func writeIfChanged(_ text: String, to path: String) throws }` (declared in `cli/`, next to its user).
  - `struct CLIResult: Equatable { let exitCode: Int32; let standardOutput: String; let standardError: String }`
  - `enum CLICommand { static func run(arguments: [String], fileSystem: CLIFileSystem) -> CLIResult }`
  - `cli/main.swift` is the only file that touches `FileManager`, `CommandLine` and `exit`.

- [ ] **Step 1: Write failing tests** with a `FakeCLIFileSystem` (private nested): `"validate of a valid rule file exits 0"`, `"validate of a file with a fault exits 1 and prints the finding line"`, `"validate of a missing file exits 2"`, `"no arguments exits 2 with usage"`, `"unknown command exits 2"`, `"generate-presets writes the writer source and exits 0"`, `"generate-presets with a fault writes nothing and exits 1"`, `"generate-presets does not write when the content is the same"`. `validate` decides rule file versus preset file by the top-level `schemaVersion` key. Findings go to standard error.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement `CLICommand` and `cli/main.swift`. `generate-presets` reads every `*.json` in `--presets` except `order.json`, reads `order.json` and `--previous`, and calls the writer.
- [ ] **Step 4:** Add the target. `Shared/XPCProtocol.swift` needs `SigningIdentity`: add the "Generate Signing Identity" script phase to the tool target, or exclude files that need it, whichever builds. Record the choice in the commit body.
- [ ] **Step 5:** Run tests and `xcodebuild build -scheme clearancekit-cli` (add a scheme if needed). Then run the built tool: `clearancekit-cli validate Presets/previous/translated-v1.json` is not a preset file; instead run it on a rule file fixture and see exit `0`.
- [ ] **Step 6:** Commit `feat(cli): clearancekit-cli validate and generate-presets (#216)`.

### Task 5: Write the 26 preset files

**Files:**
- Create: `Presets/<id>.json` for each of the 26 presets (IDs from the current `AppPreset(id:)` values), `Presets/order.json` (today's `builtInPresets` order)
- Create: `Tests/PresetCatalogEquivalenceTests.swift`

**Interfaces:**
- Consumes: Task 2 `translated-v1.json`; Task 3 `PresetCatalogValidator.validate`.

- [ ] **Step 1: Write the equivalence test** `"each preset rule decides as its translated-v1 rule"`: load `Presets/*.json` through `PresetCatalogValidator.validate` (expect `.valid`), pair each rule with the `translated-v1.json` rule of the same UUID, and for every scenario compare `CELPolicy` decisions. Scenarios per rule: each allowed signature, each allowed path, each allowed ancestor signature and path, an unknown process, each of the 6 WebKit service signatures with an allowed, an unknown and a `null` responsible process; events read and write for each `FileOperation`, on a path under `appliesPath` (expand `*` with `user`) and one outside. Use the approach of `BuiltinCELRulesDecisionTests`. Also `#expect` 26 presets and 48 rules, and the same UUID set as `translated-v1.json`.
- [ ] **Step 2: Guard-shape test** `"each preset rule keeps the responsible guard"`: for each rule, the compiled `CELRule.responsibleRead` is `.whenProcessMatches` when the translated-v1 rule's is, and is never `.forEveryProcess`; for each of the 6 WebKit signatures and one non-WebKit process, `match.matches(process)` gives the same result for both rules (Global Constraints #218).
- [ ] **Step 3:** Run. Expected: FAIL (no preset files).
- [ ] **Step 4:** Write each file. For each rule: hand-written CEL; description of 1–2 sentences (what the path holds, which processes may open it); MITRE IDs from the spec appendix row that fit the rule's path; tests per spec section 5. Preset-level fields copy today's `AppPreset` values.
- [ ] **Step 5:** Run `clearancekit-cli validate Presets/*.json` (expect exit `0`) and the tests. Expected: PASS.
- [ ] **Step 6:** Commit `feat(presets): presets as CEL rule files with tests and MITRE IDs (#208)`. Body: the MITRE ID per rule as a table, and any ID outside the appendix row with its reason.

### Task 6: Build integration; the app uses the generated catalog

**Files:**
- Modify: `clearancekit.xcodeproj/project.xcproj` (script phase `Generate Preset Catalog` and target dependency on `clearancekit-cli` in `clearancekit`, `opfilter`, `clearancekitTests`; `input-paths` the `Presets/` files; `output-paths` per Global Constraints)
- Modify: `clearancekit/Configure/AppProtections/AppPreset.swift` (`init(_ definition: PresetDefinition)`), every `builtInPresets` user (`PresetsView.swift`, `ContentView.swift`, `PolicyView.swift`, `EventsWindowView.swift`, `MCPPresetTools.swift`, `Tests/AppPresetTests.swift`, `Tests/TranslatedRuleDisplayTests.swift`)
- Delete: `clearancekit/Configure/AppProtections/Presets/` (all 27 files)
- Modify: `Tests/PresetTranslatedV1Tests.swift` (the literals are gone: keep only `#expect(decoded.count == 48)` and that every UUID is in `previousPresetRuleDefinitions`)

**Interfaces:**
- Consumes: generated `builtInPresetCatalog`, `previousPresetRuleDefinitions`.
- Produces: `let builtInPresets: [AppPreset] = builtInPresetCatalog.map(AppPreset.init)` in `AppPreset.swift`.

- [ ] **Step 1: Write the failing test** `"builtInPresets come from the generated catalog"`: `#expect(builtInPresets.map(\.id) == ` the literal list of 26 IDs in order `)` and `#expect(builtInPresets.flatMap(\.rules).count == 48)`.
- [ ] **Step 2:** Add the phases and dependencies; add `AppPreset.init(_:)`; delete the Swift presets.
- [ ] **Step 3:** Run the build and test command. Expected: `** TEST SUCCEEDED **`; `opfilter` and `clearancekit` schemes build.
- [ ] **Step 4: Manual build-fault check.** Change one expected outcome in one preset test case. Build. Expected: the build fails with `Presets/<id>.json:<line>: error: rule <UUID>: …`. Revert. Build twice with no change; the second build does not recompile `PresetCatalog.generated.swift` (check the build log). Put both outputs in the commit body.
- [ ] **Step 5:** Commit `feat(build): generate the preset catalog from Presets/ in every target (#208)`.

### Task 7: Upgrade unchanged stored preset copies

**Files:**
- Modify: `opfilter/Policy/PolicyRepository.swift`, `opfilter/Database/Database.swift` (if a new write is needed; reuse the #207 signed transaction pattern), `opfilter/main.swift`, `opfilter/XPC/XPCServer.swift`
- Create: `Tests/PresetCopyUpgradeTests.swift` (real SQLite, AR-28)

**Interfaces:**
- Consumes: `previousPresetRuleDefinitions`, `builtInPresetCatalog`.
- Produces: `func upgradePresetCopies() -> PresetCopyUpgradeOutcome` on `PolicyRepository`; `PolicyRepository.init` (or a parameter of `upgradePresetCopies`) takes `previous: [UUID: CELRuleDefinition]` and `current: [UUID: CELRuleDefinition]` so tests pass fixtures.

- [ ] **Step 1: Write failing tests:** `"an unchanged copy is upgraded in place"` (position kept, signature verifies after reload); `"an edited copy is kept"`; `"a copy equal to neither previous nor current is kept"` (Review Focus 1); `"mixed copies upgrade only the unchanged ones"` (`.upgraded(count: 1)`); `"no preset copies gives nothingToUpgrade and writes nothing"`; `"a second run after an upgrade gives nothingToUpgrade and writes nothing"` (Review Focus 5); `"a suspect user rule table gives waitingForSignatureResolution"`; `"a rolled-back write gives failed and leaves memory and disk unchanged"`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. In `main.swift`, call it after `migrateUserRulesToCEL()` with one log line per outcome, in the same style. In `XPCServer`, call it after a signature resolution returns `.resolved`, then apply and broadcast as the resolution path does.
- [ ] **Step 4:** Run tests; build `opfilter`. Expected: PASS, `** BUILD SUCCEEDED **`.
- [ ] **Step 5:** Commit `feat(opfilter): upgrade unchanged stored preset copies at start (#208)`.

### Task 8: Built-in rules get tests; storage rule gets a MITRE ID

**Files:**
- Modify: `Shared/FAAPolicy.swift` (`builtinCELRules`)
- Create: `Tests/BuiltinCELRuleChecksTests.swift`

- [ ] **Step 1: Write the failing test** `"each built-in rule passes the preset rule checks"`: encode each built-in rule with `CELRuleJSONCodec.encode` and run `PresetCatalogValidator.validateRuleFile` on it; `#expect` no findings. And `#expect(builtinCELRules[0].mitreTechniqueIDs == [MITRETechniqueID("T1562.001")!])`.
- [ ] **Step 2:** Run. Expected: FAIL (no tests, no MITRE ID). `validateRuleFile` must apply checks 1–6 (not the catalog-wide 7–8).
- [ ] **Step 3:** Add test cases per spec section 5 and the MITRE ID.
- [ ] **Step 4:** Run. Expected: PASS. The `BuiltinCELRulesDecisionTests` digest is unchanged (tests and MITRE do not change decisions).
- [ ] **Step 5:** Commit `test(cel): built-in rules carry test cases; storage rule maps to T1562.001 (#208)`.

### Task 9: Docs, ADR, release note

**Files:**
- Modify: `README.md`, `docs/documentation.html` (presets: rule files, descriptions, MITRE, tests; the start upgrade), `docs/superpowers/specs/2026-12-12-cel-preset-catalog-design.md` (Status: Implemented; "As built" section for any deviation)
- Create: `obsidian/clearancekit-obsidian/ClearanceKit/ADRs/features/ADR-F<next>-cel-preset-catalog.md`; a `Presets/README.md` that says how to add a preset and how to run `clearancekit-cli validate`
- Release note text: write to the controller's workspace file named in the dispatch, not to the repo and not to GitHub.

- [ ] **Step 1:** Write the docs and ADR (decision: JSON + Swift tool in the build; frozen previous definitions; start upgrade).
- [ ] **Step 2:** Commit `docs: CEL preset catalog, preset files and ADR (#208)`.
