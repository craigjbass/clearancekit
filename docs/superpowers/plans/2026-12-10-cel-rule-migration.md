# CEL Rule Migration and Old Engine Removal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every rule is a `CELRuleDefinition` in storage, XPC and enforcement; `checkFAAPolicy`, the engine flag, shadow mode and the Santa export are removed.

**Architecture:** `FAARule` stays only as an input shape (MDM `FAAPolicy`, legacy `user_rules` read, app form, wizard, legacy import) and goes through one function, `FAARuleTranslator.definition(for:)`, to a `CELRuleDefinition`. `PolicyRepository` moves stored `user_rules` rows to `user_cel_rules` at start, in one signed transaction. `CELDecidingPolicy` builds from CEL definitions only.

**Tech Stack:** Swift, Swift Testing, SQLite (opfilter), SwiftUI (app), NSXPC.

**Spec:** `docs/superpowers/specs/2026-12-10-cel-rule-migration-design.md`

## Global Constraints

- Every rule in `docs/architecture-rules.md` (AR-01 to AR-56) applies. Cite rule IDs in commit bodies.
- AR-16: do not remove an `@objc` selector or a coder key in this release. Removed operations keep their selector; opfilter replies `false` (or does nothing for a push) and logs at `.error`. The app stops calling them. *(Spec change: spec section 6 said "remove the XPC methods"; AR-16 wins, and the spec is changed in Task 8.)*
- AR-24: no DDL outside `DatabaseMigrations.swift`. This work adds no migration. `user_rules` stays.
- AR-54: Task 8 adds an ADR for the migration and the preset override rule.
- AR-55: each commit that changes `Shared/` or `XPCProtocol.swift` lists the consumers (`grep` hits) in its body.
- Rule UUIDs never change. New shipped UUIDs come from `uuidgen`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Each task ends with: `./scripts/check-test-imports.sh && xcodebuild test -scheme clearancekitTests -destination 'platform=macOS'` passes, then a local commit.
- WARNING: CI builds and tags a beta for each push to `main`. Push only where the app and opfilter agree: after Task 1, after Task 2, and after Task 7 (Tasks 3 to 7 go up together). Task 8 pushes on its own. Push over SSH: `git push origin main`.
- Test files never `import clearancekit` or `import uk_craigbass_clearancekit_opfilter`.
- Fakes are named `Fake…`, nested `private` in the test file.
- Deprecation text, exact: `The FAAPolicy managed preference key is deprecated and will be removed in a later version. Move these rules to the CELRules key.`
- Preset drift label, exact: `Out of date or edited`.
- Reserved ID text, exact: `This ID belongs to a built-in rule.`

## Review Focus

1. A user with stored `user_rules` rows and existing `user_cel_rules` rows upgrades: after start, every rule gives the same decision, and the rule order is old `user_rules` first. Test in Task 4.
2. `user_cel_rules` is suspect at start while `user_rules` verifies: nothing is written, the old rows stay enforced, and after the user approves, both sets are in `user_cel_rules`. Test in Task 4.
3. An MDM profile with both `FAAPolicy` and `CELRules`: the `FAAPolicy` rules come first in the managed list and the app shows the deprecation notice once. Test in Task 3.
4. "Allow this process" twice on the same CEL rule: the second signature joins the first clause list; the evaluation does not nest twice. Test in Task 5.
5. A preset turned on, then the shipped preset changes: the row shows `Out of date or edited`, and "Update to latest definition" writes the shipped definition. Test in Task 5.

---

### Task 1: Remove the Santa export

**Files:**
- Delete: `Shared/SantaMobileconfigExporter.swift`, `clearancekit/Export/SantaExportView.swift`, `Tests/SantaMobileconfigExporterTests.swift`
- Modify: `clearancekit/App/ContentView.swift` (the `exportSanta` sidebar item and its `case`), `clearancekit.xcodeproj/project.pbxproj` (file references and build phases for the three files)
- Modify docs: `docs/documentation.html` (remove the "Export as Santa FileAccessPolicy" section), `README.md` (keep the Santa comparison; remove any export claim), `obsidian/clearancekit-obsidian/ClearanceKit/Components/clearancekit-gui.md`, `Glossary.md`, `ADR-F05-write-only-rules.md`, `ADR-F07-wildcard-matching.md` (remove export references; ADR-F05 and ADR-F07 get a note: `The Santa export was removed in #207.`)
- Keep: the Santa comment in `Shared/FAAPolicy.swift` and the reference in `docs/superpowers/specs/2026-12-06-cel-engine-design.md`.

- [ ] **Step 1:** `grep -rn "Santa\|santaPath\|exportSanta" --include=*.swift --include=*.pbxproj --include=*.md --include=*.html .` and record each hit.
- [ ] **Step 2:** Delete the files and references above. Find the obsidian paths with `find obsidian -name "clearancekit-gui.md" -o -name "Glossary.md" -o -name "ADR-F05*" -o -name "ADR-F07*"`.
- [ ] **Step 3:** Run the build-and-test command. Expected: PASS, and `grep -rn "SantaMobileconfigExporter\|SantaExportView\|exportSanta" .` returns nothing.
- [ ] **Step 4:** Commit `feat!: remove the Santa export (#207)` (push: yes).

---

### Task 2: Rule model field and the shared translation

**Files:**
- Modify: `Shared/CEL/CELRuleDefinition.swift`, `Shared/CEL/CELRuleDefinitionCompiler.swift`, `Shared/CEL/FAARuleTranslator.swift`, `Shared/CEL/CELDecidingPolicy.swift` (`denyAllRule(replacing definition:)`), `opfilter/Policy/SuspectRuleLockdown.swift` (`CELRuleDefinition.lockedDown` copies the field)
- Modify: `clearancekit/Configure/CELRules/TranslatedRuleDisplay.swift` (`definition(for:)` calls the new translator function)
- Test: `Tests/CELRuleDefinitionCodingTests.swift` (create if no coding suite exists for the type; otherwise extend it), `Tests/FAARuleTranslatorTests.swift`, `Tests/CELRuleDefinitionCompilerTests.swift`

**Interfaces:**
- Produces: `CELRuleDefinition.doubleStarParentMatching: DoubleStarParentMatching` (stored `let`); the memberwise `init` gains a parameter `doubleStarParentMatching: DoubleStarParentMatching = .allNestedDirectories` placed after `authorizationSessionDuration`. (A default on a value parameter is permitted by AR-03.)
- Produces: `FAARuleTranslator.definition(for rule: FAARule) -> CELRuleDefinition` — `id: rule.id`, `title: rule.protectedPathPrefix`, `ruleDescription: ""`, `mitreTechniqueIDs: []`, `appliesPath: rule.protectedPathPrefix`, `appliesCondition`/`evaluation` from `translate(rule)`, `authorizationSessionDuration: rule.authorizationSessionDuration`, `doubleStarParentMatching: rule.doubleStarParentMatching`, `tests: []`.
- Produces: `CELRuleDefinition.usesDoubleStarCompatibilityMode: Bool` with the same logic as `FAARule.usesDoubleStarCompatibilityMode`.

- [ ] **Step 1: Write failing tests**

```swift
@Test("a definition stored before the field decodes as all nested directories")
func decodesMissingDoubleStarKey() throws {
    let json = #"{"id":"6B1F2C1E-3F0A-4C55-9D51-2A0C9E8B7A11","title":"t","ruleDescription":"","mitreTechniqueIDs":[],"appliesPath":"/tmp/a","evaluation":"DENY","authorizationSessionDuration":300}"#
    let definition = try JSONDecoder().decode(CELRuleDefinition.self, from: Data(json.utf8))
    #expect(definition.doubleStarParentMatching == .allNestedDirectories)
}

@Test("an all-nested definition encodes with no double-star key")
func encodesNoKeyForDefault() throws { /* encode with .sortedKeys; #expect(!text.contains("doubleStarParentMatching")) */ }

@Test("a stop-at-double-star definition round-trips")
func roundTripsStopAtDoubleStar() throws { /* #expect(decoded.doubleStarParentMatching == .stopAtDoubleStar) and key value "stop_at_double_star" */ }

@Test("definition(for:) keeps id, path, duration and double-star mode")
func definitionKeepsFields() { /* FAARule with stopAtDoubleStar, write-only; #expect each field and appliesCondition == "access == WRITE" */ }

@Test("compiled rule carries the definition's double-star mode")
func compilerPassesDoubleStarMode() { /* CELRuleDefinitionCompiler.compile(...) success; #expect(rule.doubleStarParentMatching == .stopAtDoubleStar) */ }
```

- [ ] **Step 2:** Run the suites. Expected: FAIL (no member `doubleStarParentMatching`).
- [ ] **Step 3:** Implement. Decoder: `decodeIfPresent(...) ?? .allNestedDirectories` with an AR-16 comment. Encoder: write the key only when the value is `.stopAtDoubleStar`. Coding key `doubleStarParentMatching`. Add the field to `withAppliesConditionIssue`'s private init copy.
- [ ] **Step 4:** Run the build-and-test command. Expected: PASS, including existing `CanonicalRulesEncodingTests` (existing rows keep their bytes).
- [ ] **Step 5:** Commit `feat(cel): carry double-star mode on CEL rule definitions (#207)` with the AR-55 consumer list, then `git push origin main`.

---

### Task 3: Built-in rules as CEL, reserved IDs, MDM FAAPolicy as CEL

**Files:**
- Modify: `Shared/FAAPolicy.swift` (add `builtinCELRules: [CELRuleDefinition]`; keep `faaPolicy` until Task 7 for the equivalence test), `Shared/CEL/CELPolicySources.swift`, `Shared/CEL/CELDecidingPolicy.swift`, `opfilter/Policy/PolicyRepository.swift`, `opfilter/Policy/ManagedPolicyLoader.swift`, `opfilter/main.swift`, `Shared/CELRuleXPCTypes.swift`, `opfilter/XPC/CELRuleListState+Repository.swift`, `opfilter/XPC/CELRuleSaveOutcome+SaveResult.swift`, `clearancekit/Configure/CELRules/CELRuleSaveFailure.swift` (or the file that maps `CELRuleSaveOutcomeKind` to text)
- Test: `Tests/CELDecidingPolicyTests.swift`, `Tests/BuiltinCELRulesEquivalenceTests.swift` (create), `Tests/PolicyRepositoryTests.swift`, `Tests/ManagedLoaderTests.swift`, `Tests/CELRuleXPCTypesCodingTests.swift`

**Interfaces:**
- Produces: `let builtinCELRules: [CELRuleDefinition]` — same two UUIDs as `faaPolicy` (`5DCEA92F-C4FB-4D5D-9E56-FD36D8F330DF`, `A5816D31-EF55-4B7C-AF20-689D7AC3EF1A`), hand-written CEL with a real title and description.
- Produces: `CELPolicySources(builtinRules: [CELRuleDefinition], managedRules: [CELRuleDefinition], userRules: [CELRuleDefinition])`. `CELDecidingPolicy.init(_:)` adds them in that order with sources `.builtin`, `.mdm`, `.user`. `CELDecidingPolicy` drops `faaRules` and `addTranslated`. `mutePatterns` = every definition's `appliesPath`.
- Produces: in `CELDecidingPolicy.init`, a user or managed definition whose `id` is in `builtinCELRules` is skipped and gets a `CELRuleCompileFailure` with `errorText: "This ID belongs to a built-in rule."` and `enforcement: .notEnforced`. *(The failure text crosses XPC today as `errorText`; this follows that existing field.)*
- Produces: `CELRuleSaveResult.reservedRuleID` and `CELRuleSaveOutcomeKind.reservedRuleID` (raw value `"reservedRuleID"`). `PolicyRepository.addCELRule`/`updateCELRule` return it when `definition.id` is a built-in ID.
- Produces: `ManagedPolicyLoader` output `[CELRuleDefinition]` via `FAARuleTranslator.definition(for:)`; `PolicyRepository` holds one `managedRules: [CELRuleDefinition]` = `FAAPolicy` rules then `CELRules` rules. `PolicyRepository.usesDeprecatedFAAPolicyKey: Bool`.
- Produces: `CELRuleListState.usesDeprecatedFAAPolicyKey: Bool`, coder key `"usesDeprecatedFAAPolicyKey"`, decoded with absence = `false` (AR-16 comment + test).
- Interim: until Task 6, `EnforcedPolicy.currentEngine` and the app's `managedRulesUpdated` push still need `[FAARule]`. Keep `State.managedFAARules: [FAARule]` and `PolicyRepository.legacyEngineRules() -> [FAARule]` = `faaPolicy + managedFAARules + user FAA rules` for those two uses only. Task 6 deletes both.

- [ ] **Step 1: Write failing tests**
  - `BuiltinCELRulesEquivalenceTests`: for each `faaPolicy` rule and the `builtinCELRules` rule with the same ID, iterate the event cases from `FAARuleTranslationEquivalenceTests` (reuse its case list; AR-48) and `#expect` the two compiled rules give the same `CELPolicyDecision`.
  - `CELDecidingPolicyTests`: `"a user rule with a built-in ID is not enforced and is listed"` — `#expect(policy.compileFailures == [CELRuleCompileFailure(ruleID: builtinID, source: .user, title:…, appliesPath:…, errorText: "This ID belongs to a built-in rule.", enforcement: .notEnforced)])` and the built-in rule still decides.
  - `PolicyRepositoryTests`: `"addCELRule with a built-in ID returns reservedRuleID"` — `#expect(result == .reservedRuleID)` and the fake database has no save.
  - `ManagedLoaderTests`: `"FAAPolicy rules come before CELRules rules"` — `#expect(repository.policySources().managedRules.map(\.id) == [faaID, celID])`; `"FAAPolicy present sets the deprecation flag"`; `"no FAAPolicy rules leaves the flag false"`.
  - `CELRuleXPCTypesCodingTests`: `"list state without the deprecation key decodes as false"`; `"reservedRuleID outcome round-trips"`.
- [ ] **Step 2:** Run. Expected: FAIL (missing symbols).
- [ ] **Step 3:** Implement. In `opfilter/main.swift`, log at `.default` the exact deprecation text when the `FAAPolicy` rule count is above 0. In the app, the save failure text for `.reservedRuleID` is the exact reserved ID text; the managed rules section shows the exact deprecation text when the flag is `true`.
- [ ] **Step 4:** Run the build-and-test command. Expected: PASS.
- [ ] **Step 5:** Commit `feat(opfilter): built-in rules and MDM FAAPolicy as CEL definitions (#207)` with AR-55 list. Do not push (see Global Constraints).

---

### Task 4: Startup migration of stored user rules

**Files:**
- Modify: `opfilter/Policy/PolicyRepository.swift`, `opfilter/Database/Database.swift`, `opfilter/main.swift`
- Test: `Tests/PolicyRepositoryTests.swift` (fake database), `Tests/DatabaseTests.swift` (real SQLite, AR-28)

**Interfaces:**
- Produces: `PolicyDatabaseProtocol.saveUserRuleMigration(_ celRules: [CELRuleDefinition])` — one transaction: `user_rules` replaced with `[]`, `user_cel_rules` replaced with `celRules`, both signed (`Database` uses `inTransaction` and `replaceRows`, as `saveSignatureIssueResolution` does).
- Produces: `enum UserRuleMigrationOutcome: Equatable { case nothingToMigrate; case migrated(count: Int); case waitingForSignatureResolution }`.
- Produces: `PolicyRepository.migrateUserRulesToCEL() -> UserRuleMigrationOutcome`, called once in `opfilter/main.swift` after the repository is built and before the first policy build; the outcome is logged (AR-05).
- State change: `State.userRules: [FAARule]` becomes `State.unmigratedUserRules: [CELRuleDefinition]` (translated at load). `pendingSuspectUserRules` stays `[FAARule]?`.
- `policySources().userRules` order: `unmigratedUserRules` + `(pendingSuspectUserRules ?? []).map { FAARuleTranslator.definition(for: $0.lockedDown) }` + `userCELRules` + `(pendingSuspectUserCELRules ?? []).map(\.lockedDown)`.
- Rules for `migrateUserRulesToCEL()`:
  - `unmigratedUserRules` empty → `.nothingToMigrate`.
  - `pendingSuspectUserCELRules != nil` or `pendingSuspectUserRules != nil` → `.waitingForSignatureResolution`, no write.
  - else: `merged = unmigratedUserRules + userCELRules.filter { id not in unmigrated }`. Where an ID is in both, keep the `userCELRules` row in the unmigrated row's position and log the dropped `user_rules` row ID at `.error`. Call `saveUserRuleMigration(merged)`, set `userCELRules = merged`, `unmigratedUserRules = []` → `.migrated(count:)`.
- `resolveSignatureIssue(_:)`: the resolution sets `userRules: .replace([])` whenever `unmigratedUserRules` is not empty or `pendingSuspectUserRules != nil`, and `userCELRules: .replace(translatedAcceptedUserRules + unmigratedUserRules + restoredCELRows)` with the same ID rule as above. On `.approve`, `translatedAcceptedUserRules` = every suspect `user_rules` row through `FAARuleTranslator.definition(for:)`, **not** filtered by `rejection(of:)`. On `.reject`, it is `[]`. `restoredCELRows` = `celRulesToRestore` output on approve, or current `userCELRules` when the CEL table verified.
- `addRule`, `updateRule`, `removeRule` on `PolicyRepository` are deleted. In `XPCServer.swift`, the three selectors reply `false` and log at `.error` from this task on (the app moves to the CEL selectors in Task 5; nothing is pushed in between). `encodedUserRules()` returns `[]` encoded (kept only for the AR-16 selector).
- `Database.saveUserRules` is deleted. `loadUserRulesResult` stays.

- [ ] **Step 1: Write failing tests** (`PolicyRepositoryTests`, fake database that records the last migration rows and rejects duplicate IDs per AR-46)
  - `"verified user rules migrate in front of existing CEL rules"` — `#expect(outcome == .migrated(count: 2))`; `#expect(fake.savedMigration?.map(\.id) == [faaA, faaB, celC])`; `#expect(fake.userRuleRows == [])`.
  - `"a rule in both tables keeps the CEL row"` — `#expect(savedMigration.map(\.id) == [shared, celC])` and the kept row's `evaluation` equals the CEL row's.
  - `"suspect CEL table delays the migration"` — `#expect(outcome == .waitingForSignatureResolution)`; `#expect(fake.savedMigration == nil)`; `policySources().userRules.map(\.id).first == faaA`.
  - `"approve after a delayed migration writes both sets"` — resolution `userCELRules == .replace([faaA translated, celC])` and `userRules == .replace([])`.
  - `"suspect user rules migrate on approve, including a rule that does not compile"` — a suspect row whose translation fails to compile is in the written CEL rows.
  - `"suspect user rules are discarded on reject"` — `userRules == .replace([])`, no translated rows written.
  - `"no stored user rules is nothing to migrate"`.
  - `"migration keeps decisions"`: build `CELDecidingPolicy` from `policySources()` before and after the migration for a fixed request list; `#expect` equal decisions.
- [ ] **Step 2:** `DatabaseTests`: `"saveUserRuleMigration empties user_rules and signs user_cel_rules"` on a temporary database: after the call, both loads return `.ok`, `user_rules` rows `== []`, CEL rows equal input.
- [ ] **Step 3:** Run. Expected: FAIL.
- [ ] **Step 4:** Implement.
- [ ] **Step 5:** Run the build-and-test command. Expected: PASS.
- [ ] **Step 6:** Commit `feat(opfilter): move stored user rules to the CEL rule table at start (#207)`. Do not push (see Global Constraints).

---

### Task 5: App and MCP on CEL rules only

**Files:**
- Modify: `clearancekit/Configure/Policy/PolicyStore.swift`, `PolicyView.swift`, `RuleEditView.swift`, `RuleServiceProtocol.swift`, `PolicyExportView.swift`, `PolicyImportView.swift`, `DoubleStarCompatibilityRuleCount.swift`; `clearancekit/Configure/CELRules/*` (merged list); `clearancekit/Configure/AppProtections/AppPreset.swift`, `AppProtectionStore.swift`, `PresetsView.swift`, `ProtectionDraft.swift`, every file in `Presets/`; `clearancekit/Monitor/Events/EventsWindowView.swift`; `clearancekit/App/XPCClient.swift`, `XPCPushReceivers.swift`, `ContentView.swift`; `clearancekit/Export/ClearanceKitMobileconfigExporter.swift`, `ClearanceKitExportView.swift`; `Shared/PolicyExportDocument.swift`; `clearancekit/MCP/MCPRuleTools.swift`, `MCPRuleChange.swift`, `MCPPresetTools.swift`, `MCPTools.swift`, `MCPParameter.swift`, `MCPAllowRiskGate.swift`, `MCPToolFailure.swift`
- Create: `clearancekit/Configure/CELRules/CELAllowClause.swift` (one purpose: add an allow clause to an evaluation)
- Test: `Tests/CELAllowClauseTests.swift` (create), `Tests/PolicyStoreTests.swift`, `Tests/CELRuleStoreTests.swift`, `Tests/PolicyExportDocumentTests.swift`, `Tests/MCPRuleChangeTests.swift`, `Tests/MCPAllowRiskGateTests.swift`, `Tests/AppPresetTests.swift` (create if absent), `Tests/AdventCalendarPresetPathTests.swift`

**Interfaces:**
- Produces: `enum CELAllowClause { static func allowingProcess(signature: ProcessSignature, in evaluation: String) -> String; static func allowingAncestor(signature: ProcessSignature, in evaluation: String) -> String }`. Shapes, exact:
  - process: `process.signature in ["<sig>"] ? ALLOW : (<evaluation>)`
  - ancestor: `process.ancestors.exists(ancestor, ancestor.signature in ["<sig>"]) ? ALLOW : (<evaluation>)`
  - When `evaluation` already starts with the same shape, the new quoted signature is added to the end of that list; no second wrap. Literals go through `CELStringLiteral.quoted`. `<sig>` is `ProcessSignature`'s `team:signing` text form as used by `FAARuleTranslator` for `.signature`.
  - Recognise the existing shape by parsing with `CELParser`, not by string matching. *(Builder call: string prefix matching breaks on whitespace the user typed.)*
- Produces: `AppPreset.rules: [CELRuleDefinition]` (each preset file maps its `FAARule` literals with `FAARuleTranslator.definition(for:)`); `enabledState(in: [CELRuleDefinition])`, `hasDrifted(in: [CELRuleDefinition]) -> Bool` (`!=` on the definition).
- Produces: `PolicyExportDocument` `schemaVersion` 2 with `rules: [CELRuleDefinition]`; decoding version 1 maps `[FAARule]` through `FAARuleTranslator.definition(for:)`. A test pins version 2 keys (AR-15).
- Produces: `ClearanceKitMobileconfigExporter` writes key `CELRules` with the same dictionary shape `ManagedCELRuleParser` reads.
- App stores read rules only from the CEL rule stream (`CELRuleListState`). `PolicyStore`'s `[FAARule]` lists and the `managedRulesUpdated`/`userRulesUpdated` receivers are removed from app logic (selectors stay on `ClientProtocol`; the app receiver logs and ignores).
- Form editor: `RuleEditView` builds an `FAARule` draft and saves `FAARuleTranslator.definition(for:)` through `CELRuleStore.save(_:mode:)`. Editing an existing rule always opens the CEL editor.
- App Protection: `AppProtection.snapshotRules: [FAARule]` stays in `UserDefaults`. The wizard opens for edit only when, for every draft, the user CEL rule with the same ID equals `FAARuleTranslator.definition(for: draft)`; else the CEL editor opens.
- MCP: `add_rule` and `update_rule` take one parameter `rule` = `CELRuleDefinition` JSON; `list_rules` returns each rule as `CELRuleDefinition` JSON; `list_presets` returns preset rules as JSON. The `MCPParameter` cases for paths and signatures are removed; `MCPToolNameTests` keeps the same tool names. `MCPAllowRiskGate` uses `CELAllowRisk`. Update the AR-22 constraint tests to the new parameters.

- [ ] **Step 1: Write failing tests**
  - `CELAllowClauseTests`: `"process clause wraps the evaluation"` — input `DENY`, sig `TEAM1:com.example.a` → exact string `process.signature in ["TEAM1:com.example.a"] ? ALLOW : (DENY)`; `"second process signature joins the list"` → `process.signature in ["TEAM1:com.example.a", "TEAM2:com.example.b"] ? ALLOW : (DENY)`; same two for ancestor; `"result compiles"` — `CELCompiler.compile(result, expecting: .decision)` succeeds.
  - `AppPresetTests`: `"edited copy has drifted"`, `"identical copy has not drifted"`, `"every preset rule compiles"` (iterate the preset source list, AR-48), `"preset UUIDs are unchanged"` (pin the full ID list once with literals).
  - `PolicyExportDocumentTests`: `"version 1 document imports as CEL definitions"`, `"version 2 keys are pinned"`.
  - `PolicyStoreTests` / `CELRuleStoreTests`: `"allow process on a CEL rule saves the wrapped evaluation"` — fake service captures the update; list unchanged before the fake broadcast, changed after (AR-42).
  - `MCPRuleChangeTests`: `"add_rule accepts CEL JSON"`, `"add_rule rejects the old field parameters"`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Merged rule list layout is the builder's call; rows show title, path pattern, source, and `Out of date or edited` for a drifted preset copy.
- [ ] **Step 4:** Run the build-and-test command. Expected: PASS.
- [ ] **Step 5:** Run the app (`run` skill) and check: rule list shows built-in, managed and user rules; "New rule from form" saves; "Allow this process" from the Events window changes the rule. Report what was and was not checked (AR-50).
- [ ] **Step 6:** Commit `feat(app): rules are CEL everywhere; form and wizard save CEL; MCP takes CEL (#207)`. Do not push (see Global Constraints).

---

### Task 6: Remove the old engine, the engine flag and shadow mode

**Files:**
- Modify: `opfilter/Filter/EnforcedPolicy.swift` (becomes a thin wrapper of `CELDecidingPolicy`, or is replaced by it at call sites — implementer's choice), `opfilter/Filter/PolicyDecider.swift`, `opfilter/Filter/FileAuthPipeline.swift` (remove `shadowEnabled`, `shadowSubmit`, `submitToShadow`), `opfilter/main.swift`, `opfilter/Policy/PolicyRepository.swift`, `opfilter/XPC/XPCServer.swift`, `opfilter/XPC/CELRuleListState+Repository.swift`, `Shared/FeatureFlag.swift`, `Shared/FAAPolicy.swift`
- Delete: `opfilter/Filter/CELShadowEvaluator.swift`, `CELShadowMetrics.swift`, `CELShadowMismatchBuffer.swift`, `opfilter/XPC/CELShadowMismatchBroadcaster.swift`, `opfilter/Policy/ManagedCELEngineDecidesLoader.swift`, `ManagedCELEngineDecidesParser.swift`, `clearancekit/Monitor/CELShadow/` (whole folder), `clearancekit/App/CELShadowStreamSession.swift`, `clearancekit/App/CELShadowMismatchAccumulator.swift`, and their tests; `Shared/CELShadow*.swift` types only where no `@objc` protocol signature uses them (AR-16: a type in a kept selector signature stays).
- Test: `Tests/PolicyDecisionTests.swift`, `Tests/FileAuthPipelineTests.swift`, `Tests/FileAuthPipelineCELEngineTests.swift`, `Tests/CELDecidingEquivalenceTests.swift`, `Tests/FAARuleTranslationEquivalenceTests.swift` and every test that calls `checkFAAPolicy`.

**Interfaces:**
- Consumes: Task 3 `builtinCELRules`, Task 4 policy sources, Task 5 app on CEL rules only.
- Removes: `checkFAAPolicy`, `classifyPaths` over `[FAARule]`, `PathRuleClassification`, `faaPolicy`, `CELEngineSetting`, `CELEngineMode`, `CELEngineManagement` use in logic, `PolicyRepository.legacyEngineRules()`, `celEngineDecides`, `setCELEngineDecides`, `celShadowModeEnabled`, `setCELShadowModeEnabled`, `FeatureFlagID.celEngineDecides`, `FeatureFlagID.celShadowModeEnabled`.
- Kept selectors (AR-16), opfilter bodies: `setCELEngineDecides` → reply `false`, log; `setCELShadowModeEnabled` → reply `false`, log; `beginCELShadowStream` → reply the not-configured state, log; `endCELShadowStream` → reply `true`; `addRule`/`updateRule`/`removeRule` → reply `false`, log. `CELRuleListState.celEngineDecides` is always `true`, `celEngineManagement` always `.userSetting`. The `pushMetrics` shadow argument sends an empty/zero snapshot if its type must stay.
- Kept: glob matchers, `ProcessSignature`, `RuleSource`, `DoubleStarParentMatching`, `FAARule` (type), `PolicyDecision`.

- [ ] **Step 1:** Convert each test that compares the two engines into a CEL-only test with literal expected decisions (AR-44). Delete tests whose only subject is removed code.
- [ ] **Step 2:** Remove the code above; follow compiler errors to every call site.
- [ ] **Step 3:** `XPCServer.swift` is not in the test target. Read each kept selector body in `XPCServer.swift` and state in the commit body that this check was manual (AR-50).
- [ ] **Step 4:** Run the build-and-test command. Expected: PASS; `grep -rn "checkFAAPolicy\|celEngineDecides\|CELShadowEvaluator" opfilter Shared clearancekit Tests` returns only the kept `@objc` selector names.
- [ ] **Step 5:** Measure: run `Tests/CELBenchmarkTests.swift` before and after; put both per-decision numbers in the commit body (AR-36).
- [ ] **Step 6:** Commit `feat!(opfilter): CEL is the only engine; remove the engine flag and shadow mode (#207)`. Do not push (see Global Constraints).

---

### Task 7: Remove leftover FAARule plumbing

**Files:**
- Modify: every remaining `FAARule` reference outside the kept roles (MDM parser, legacy table read, suspect `user_rules` resolution, app form draft, App Protection drafts, legacy import, presets' source literals, translator).
- Modify: `Shared/AllowRisk.swift` (remove the `FAARule` path if `CELAllowRisk` covers every caller), `clearancekit/Configure/AllowRiskGate.swift`, `clearancekit/Configure/CELRules/FAARuleJSONView.swift` (delete if no caller), `clearancekit/Configure/CELRules/TranslatedRuleDisplay.swift` (delete if no caller).

- [ ] **Step 1:** `grep -rn "FAARule\b" --include=*.swift opfilter Shared clearancekit` and classify each hit as a kept role or a leftover.
- [ ] **Step 2:** Remove leftovers and their tests.
- [ ] **Step 3:** Run the build-and-test command. Expected: PASS.
- [ ] **Step 4:** Commit `refactor: remove FAARule outside its input roles (#207)`, then `git push origin main` (pushes Tasks 3 to 7).

---

### Task 8: Docs, ADR and release note

**Files:**
- Modify: `docs/superpowers/specs/2026-12-10-cel-rule-migration-design.md` (section 6: selectors stay per AR-16; Task 5 bodies), `docs/documentation.html` (MDM: `FAAPolicy` deprecated, `CELRules` is the key; `CELEngineDecides` has no effect; rule editing; shadow mode removed), `README.md` if it describes the FAA rule format or shadow mode.
- Create: `obsidian/clearancekit-obsidian/ClearanceKit/ADRs/features/ADR-F<next>-cel-rule-migration.md` — decision: stored rules move to `user_cel_rules` at start; presets override by same UUID; built-in IDs reserved; `user_rules` kept empty for a later drop. Find `<next>` with `ls obsidian/clearancekit-obsidian/ClearanceKit/ADRs/features`.
- Release note text (for the owner to add to the release made by CI; do not create a release): the four lines in the spec's "Release note" section, plus: "A stored rule with a path that is not valid (for example `/`) is listed and no longer enforced."

- [ ] **Step 1:** Write the changes.
- [ ] **Step 2:** `grep -rn "shadow mode\|cel_engine_decides\|CELEngineDecides" docs README.md obsidian` and fix each stale hit.
- [ ] **Step 3:** Commit `docs: CEL rule migration, FAAPolicy deprecation and ADR (#207)`, then `git push origin main`.
- [ ] **Step 4:** Comment on issue #207 with the commit list and close it only if the owner says so.
