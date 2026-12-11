# CEL Rule Migration and Old Engine Removal — Design

**Status:** Implemented
**Date:** 2026-12-10
**Issue:** #207 (tracking: #208)

## Intent

#203 made CEL the engine that decides. Every `FAARule` is translated to CEL when the policy loads. The old engine (`checkFAAPolicy`) stays as a fallback behind the `cel_engine_decides` flag, and shadow mode compares the two engines.

This work completes the move to CEL:

- Every rule is a `CELRuleDefinition`, stored and sent as one. Each rule keeps its UUID.
- `checkFAAPolicy`, `FAARule` storage, the engine flag, shadow mode and the Santa export go away.
- The app keeps a form editor and the App Protection wizard for users who do not write CEL. Both save CEL rules.
- MCP reads and writes CEL rules only.

## Goals

- One rule model in storage, XPC and enforcement: `CELRuleDefinition`.
- Stored user `FAARule` rows move to `user_cel_rules` at opfilter start, with no tamper warning on upgrade.
- MDM profiles that use the `FAAPolicy` key continue to work, with a deprecation notice.
- Presets ship as CEL rules. A user copy with a preset UUID shows "out of date or edited" when it differs from the shipped definition.
- Removal of the Santa export, as the issue lists it.

## Non-goals

- Dropping the `user_rules` table. The table stays, empty. A later issue drops it.
- Removing the `FAAPolicy` MDM key. A later version removes it. The notice does not name the version.
- Changes to jail rules (`JailRule`), the global allowlist or the baseline allowlist.
- A new CEL language feature.

## Anti-goals

- A decision for a migrated rule that differs from the decision before the upgrade.
- A tamper warning (`DatabaseSignatureIssueView`) that every user sees after the upgrade.
- A user rule that replaces a built-in rule.
- A user rule lost in the migration. A row that fails translation stays enforced as a deny-all rule and is listed as a compile failure.

## Constraints

- AR-01 to AR-56 (`docs/architecture-rules.md`).
- ADR-O09: no third-party dependency.
- SQL migrations in `opfilter/Database/DatabaseMigrations.swift` have no signing key. A signed table can only change inside `PolicyRepository`.
- Rule UUIDs never change. New shipped UUIDs come from `uuidgen`.
- ADR-A11: an XPC selector is sent only when the app and opfilter are the same build (`ServiceBuildCompatibility`).
- No PRs. Commits go to `main` and are pushed directly (owner decision).

## Decisions taken with the owner

| Decision | Choice |
|---|---|
| Structured front-ends | The app keeps the form editor (`RuleEditView`) and the App Protection wizard. Each one builds an `FAARule`-shaped draft and saves the translated CEL rule. MCP exposes CEL only. |
| MDM `FAAPolicy` key | opfilter continues to read the key and translates each rule at load. opfilter logs a deprecation warning, and the app shows a deprecation notice. The notice says the key will be removed in a later version, with no version number. |
| User edits to shipped rules | Override by the same UUID (issue option 2), for **presets only**. Built-in rules stay fixed. opfilter rejects a user rule with a built-in rule UUID. |
| Stored rule migration | Startup migration in `PolicyRepository` (option 1 below). |
| Changes to existing user rules | "Allow this process" and "Allow this ancestor" add an allow clause in front of the CEL evaluation. App Protection keeps its drafts in app `UserDefaults` and opens the wizard only when the stored CEL still matches the draft translation. |
| Delivery | Commits pushed directly to `main`. |

## Approaches for the storage migration

1. **Startup migration in `PolicyRepository` (chosen).** opfilter has the signing key at start. If `user_rules` verifies, opfilter translates the rows, appends them to `user_cel_rules`, empties `user_rules` and signs both tables in one transaction. No user sees a warning.
2. **SQL migration, then a re-sign prompt.** Each user must accept a tamper warning after the upgrade. Users learn to accept the warning without reading it. Rejected.
3. **Keep `user_rules` as read-only input.** No migration, but `FAARule` storage stays, and the issue asks to remove it. Rejected.

## Design

### 1. Rule model

- `CELRuleDefinition` gets a new optional field `doubleStarParentMatching: DoubleStarParentMatching`. A missing key decodes as `.allNestedDirectories` (AR-16: older rows and older peers send no key). The encoder writes the key only for `.stopAtDoubleStar`, so existing signed CEL rows encode to the same bytes.
- `CELRuleDefinitionCompiler` passes the field to `CELRule`. Today it sets `.allNestedDirectories`.
- `FAARule` stays as a Swift type in two roles only, and is never stored or sent over XPC:
  - the input shape of the MDM `FAAPolicy` parser (opfilter), and
  - the draft shape of the app form editor, the App Protection wizard and the legacy policy import.
- A new `FAARuleTranslator.definition(for:)` in `Shared/CEL/` builds a `CELRuleDefinition` from an `FAARule`. Title and applies path are the path pattern, description is empty, MITRE IDs and tests are empty, and `doubleStarParentMatching` is copied. `TranslatedRuleDisplay.definition(for:)` moves to this function.

### 2. Built-in rules

- `faaPolicy` in `Shared/FAAPolicy.swift` becomes `builtinCELRules: [CELRuleDefinition]`, written as CEL source with the same UUIDs. A test proves that each new definition compiles to the same decisions as the translated old rule, on the cases in `FAARuleTranslationEquivalenceTests`.
- `CELPolicySources` becomes `builtinRules`, `managedRules`, `userRules`, all `[CELRuleDefinition]`. `CELDecidingPolicy` loses `faaRules` and `addTranslated`.
- opfilter rejects `addCELRule` and `updateCELRule` for a UUID in `builtinCELRules`. The save outcome is a new `CELRuleSaveOutcome` case `.reservedRuleID`. The app shows "This ID belongs to a built-in rule."

### 3. Stored user rule migration

- On load, `PolicyRepository` reads `user_rules`.
  - **Both `user_rules` and `user_cel_rules` verify, and `user_rules` is not empty:** translate each row with `FAARuleTranslator.definition(for:)`. Insert the definitions into `user_cel_rules` **before** the existing CEL rows, in their `user_rules` order. Today the policy order is user `FAARule`s before user CEL rules, and the first rule wins a tie in `rulesProtecting` (`Shared/CEL/CELPolicy.swift`), so this order keeps every decision. Delete every `user_rules` row. Sign both tables in one transaction. Log the number of migrated rows. *(Builder call.)*
  - **`user_cel_rules` is suspect:** do not migrate. The migration waits until every user rule table verifies or is resolved, so the migration never signs over rows that the user has not reviewed. *(Builder call.)*
  - **Same UUID in both tables:** the `user_cel_rules` row wins. The `user_rules` row is logged and dropped.
  - **Suspect:** do not migrate. The existing suspect flow holds the rows in `pendingSuspectUserRules` and enforces the locked-down form. When the user resolves the signature issue and accepts, the accepted rows migrate in the same transaction as the resolve. Accepted `user_rules` rows do not go through the `celRulesToRestore` rejection filter: every accepted row migrates, and a row that does not compile is enforced as deny-all. *(Builder call.)* When the user discards, the rows are deleted.
  - **Empty:** nothing to do.
- **Invalid path.** `FAARule.protectedPathPrefix` was never checked, so a stored row can have a path that `PathPatternValidator` rejects (for example `/` or a relative path). The row migrates unchanged. `CELRuleDefinitionCompiler` lists the rule as `.invalidPath` and does not enforce it, because a deny-all rule on `/` denies every file on the Mac. opfilter logs each such rule, and the release note states the change. *(Builder call.)*
- **Built-in UUID.** A stored row or an MDM rule with a built-in rule UUID migrates unchanged. The deciding policy keeps the built-in rule, skips the row, and lists the row as a compile failure with the text "This ID belongs to a built-in rule". The user can delete the row. *(Builder call.)*
- A row that fails CEL compile after translation is still migrated. The deciding policy enforces it as deny-all and lists it as a compile failure, the same as today.
- `Database` keeps `loadUserRulesResult` and gains a delete of all `user_rules` rows. Writes of `FAARule` rows (`saveUserRules`) go away.

### 4. MDM

- `ManagedPolicyLoader` and `ManagedPolicyParser` stay. The loader output becomes `[CELRuleDefinition]` through `FAARuleTranslator.definition(for:)`, with source `.mdm`. In `CELPolicySources.managedRules`, the `FAAPolicy` rules come before the `CELRules` rules, the same as today. *(Builder call.)*
- When the `FAAPolicy` key holds at least one rule, opfilter logs at `.default` level: "The FAAPolicy managed preference key is deprecated and will be removed in a later version. Move these rules to the CELRules key."
- The managed rule list sent to the app carries a new flag `usesDeprecatedFAAPolicyKey`. The app shows the notice text above the managed rules section.
- `ManagedCELEngineDecidesLoader`, `ManagedCELEngineDecidesParser` and the `CELEngineDecides` key go away. opfilter ignores the key.

### 5. Presets and App Protection

- `AppPreset.rules` becomes `[CELRuleDefinition]`. Each preset file keeps its `FAARule` literals and maps them through `FAARuleTranslator.definition(for:)`, so no UUID and no decision changes.
- Turning a preset on saves each preset rule as a user CEL rule with the preset UUID (`addCELRule`).
- `enabledState(in:)` and `hasDrifted(in:)` take `[CELRuleDefinition]`. A user rule with a preset UUID that differs from the shipped definition shows "Out of date or edited". "Update to latest definition" writes the shipped definition over the user rule, as today.
- `AppProtection.generateRules` keeps building `FAARule` values, and the wizard saves the translated definitions.
- App Protection keeps its `FAARule` drafts in the app `UserDefaults` (`snapshotRules`), as today. These drafts are an edit source only. opfilter never reads them. Edit, turn off and remove act on the user CEL rules with the draft UUIDs. The wizard opens for edit only when each stored CEL rule still equals `FAARuleTranslator.definition(for:)` of its draft. When the user has changed the CEL, the rule opens in the CEL editor (owner decision).

### 5a. Allow actions in the Events window

- "Allow this process" and "Allow this ancestor" change the CEL evaluation of the rule that denied the event (owner decision).
- "Allow this process" puts `process.signature in ["<signature>"] ? ALLOW : (<old evaluation>)` in front of the evaluation. "Allow this ancestor" puts `process.ancestors.exists(ancestor, ancestor.signature in ["<signature>"]) ? ALLOW : (<old evaluation>)` in front.
- When the evaluation already starts with that exact clause shape, the action adds the signature to the list. The evaluation does not grow one level deeper for each allow, so the parser depth limit is not reached.
- The changed rule goes through the normal CEL save path (`updateCELRule`), with the allow-risk gate and Touch ID as today.
- A rule from MDM or a built-in rule cannot be changed, the same as today.
- `countDoubleStarCompatibilityRules` and the banner read `CELRuleDefinition.doubleStarParentMatching`.

### 6. Engine, flag and shadow mode removal

- Remove `checkFAAPolicy` and the decision code in `Shared/FAAPolicy.swift` that only it uses. Keep the glob matchers, `ProcessSignature`, `RuleSource`, `DoubleStarParentMatching` and `FAARule` (as a draft type).
- Remove `FeatureFlagID.celEngineDecides`, `setCELEngineDecides`, the engine toggle, `CELEngineMode`, and the fallback branch in `FileAuthPipeline` and `PolicyDecider`. Stored flag rows stay in `feature_flags` and are ignored.
- Remove shadow mode: `CELShadowEvaluator`, `CELShadowMetrics`, `CELShadowMismatchBuffer`, `CELShadowMismatchBroadcaster`, the shadow stream XPC methods, `CELShadowView`, `CELShadowStreamSession`, `CELShadowMismatchAccumulator`, the shared shadow types and `FeatureFlagID.celShadowModeEnabled`.
- The `@objc` XPC selectors `addRule`, `updateRule`, `removeRule`, `managedRulesUpdated` and `userRulesUpdated` stay in `XPCProtocol.swift` (AR-16). opfilter replies false or "not configured" and no longer sends the pushes. The app reads rules from the CEL rule stream only.

### 7. App

- The Policy screen and the CEL rules screen merge into one rule list built from `CELRuleListState`. Each row shows title, path pattern and source.
- "New rule" opens the CEL editor. "New rule from form" opens `RuleEditView`. A rule made by the form opens in the CEL editor when the user edits it again.
- Policy export writes `PolicyExportDocument` schema version 2, with `rules: [CELRuleDefinition]`. Import reads version 1 (translated through `FAARuleTranslator.definition(for:)`) and version 2.
- `ClearanceKitMobileconfigExporter` writes the `CELRules` key, not `FAAPolicy`.
- Remove the Santa export as the issue lists it, with the doc changes it lists.

### 8. MCP

- `list_rules`, `add_rule`, `update_rule`, `remove_rule` take and return `CELRuleDefinition` JSON. The structured field parameters (`MCPParameter` cases for paths and signatures) go away.
- The MCP allow-risk gate uses `CELAllowRisk`.
- `list_presets` lists each preset rule as CEL JSON.

### 9. Commit order

Each step builds and passes `./scripts/check-test-imports.sh && xcodebuild test -scheme clearancekitTests -destination 'platform=macOS'` before the push.

1. Remove the Santa export.
2. Add `doubleStarParentMatching` to `CELRuleDefinition` and `FAARuleTranslator.definition(for:)`.
3. Built-in rules as CEL, and the reserved-ID check.
4. MDM `FAAPolicy` to CEL, with the deprecation log and flag.
5. Startup migration of `user_rules`.
6. App and MCP move to CEL rules only. Presets and App Protection save CEL.
7. Remove `checkFAAPolicy`, the engine flag, shadow mode and the old XPC methods.
8. Docs and release note.

## Testing

- Migration: characterisation tests in `PolicyRepositoryTests` for verified, suspect-accept, suspect-discard, empty, and duplicate-UUID cases, with a fake database.
- Decision equality: each migrated built-in rule and each preset rule gives the same decision as the old `FAARule` on the existing equivalence cases. These tests run before step 7 removes `checkFAAPolicy`, and stay as CEL-only decision tests after.
- Coding: `CELRuleDefinition` with and without `doubleStarParentMatching` round-trips, and an existing row encodes to the same bytes.
- Reserved ID: `addCELRule` with a built-in UUID returns `.reservedRuleID`.

## As built

- Reserved IDs: a built-in UUID is reserved. opfilter refuses a user save with a built-in UUID (`CELRuleSaveOutcomeKind.reservedRuleID`, text "This ID belongs to a built-in rule."). A stored or MDM rule with a built-in UUID is listed and not enforced.
- Invalid paths: a stored or MDM `FAAPolicy` rule whose path `PathPatternValidator` rejects (for example `/`, `/Users/*//Secrets` or a relative path) is listed and not enforced. The old engine enforced these rules.
- Migration: the move of `user_rules` rows to `user_cel_rules` is one signed transaction, in front of existing CEL rows. A suspect table makes the move wait for the user's signature decision. A rolled-back write leaves state unchanged and logs `.failed`. `user_rules` stays as an empty table.
- Presets: a user rule with a preset UUID that differs from the shipped definition shows "Out of date or edited". "Update to latest definition" writes the shipped definition.
- MDM: `FAAPolicy` is deprecated, still read, translated to CEL and placed before `CELRules`. `CELEngineDecides` has no effect. `CELRules` accepts the optional `DoubleStarParentMatching` key. In a `CELRules` entry, an unknown value writes an error log line and uses `all_nested_directories`. An unknown value in a `FAAPolicy` entry writes a warning log line and uses the same fallback.
- Allow cache: the allow cache uses a per-rule responsible guard (#218).
- Allow clause placement: "Allow this process" in the Events window adds an allow clause in the correct branch of the rule's CEL expression.
- App Protection: turning off a protection whose CEL rule was edited asks for confirmation.
- MCP: `add_rule` and `update_rule` take `rule` as CEL rule JSON text. `list_rules` takes an optional `limit` request parameter and returns plain text: a header line "Rules: N total, M shown, K left out by limit L." followed by each rule as its `[source]` and its CEL rule JSON. MCP runs the rule's tests before it saves the rule.

## Release note

- Stored rules move to the CEL rule table on first start.
- The `FAAPolicy` managed preference key is deprecated and will be removed in a later version. Use `CELRules`.
- The `CELEngineDecides` managed preference key has no effect.
- Shadow mode is removed.
- A stored or MDM rule with a path that is not valid (for example `/`) is listed and no longer enforced.
- MCP rule tools take CEL rule JSON.
- The Santa export is removed. Users who need it must export from the last release that has it.

## Left to the builder

- Exact names of new types and cases.
- Layout of the merged rule list.
- The CEL source text of the two built-in rules, within the equivalence test.
