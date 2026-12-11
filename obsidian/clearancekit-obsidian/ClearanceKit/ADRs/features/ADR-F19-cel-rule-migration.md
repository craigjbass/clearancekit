---
id: ADR-F19
domain: features
date: 2026-12-10
status: Accepted
supersedes: ADR-F04 (preset storage as FAARule only), ADR-F03 (FAAPolicy as the managed rule key only)
---
# ADR-F19: Every Rule Is a CEL Rule

## Context

#203 made CEL the engine that decides. opfilter translated each `FAARule` to CEL at load time and kept the old engine (`checkFAAPolicy`) as a fallback behind the `cel_engine_decides` flag. Shadow mode compared the two engines. Two rule models then existed in storage, XPC, the app and MCP.

## Options

1. **Keep both models.** Every rule change touches two code paths. The old engine stays.
2. **Convert stored rules once, at opfilter start, into the CEL table.** One model remains. The conversion needs a signed write.
3. **Convert stored rules at each load and never write them.** The user sees translated rules that they cannot edit as CEL.

## Decision

**Option 2.** The owner chose option 2.

- opfilter moves the rows in `user_rules` to `user_cel_rules` at start, in one signed transaction, in front of the existing CEL rows. A suspect table makes the move wait for the user's signature decision. A rolled-back write leaves state unchanged and logs `.failed`.
- `user_rules` stays as an empty table. A later migration can drop it.
- The built-in rules are hand-written CEL (`builtinCELRules`) with the same UUIDs as before. These UUIDs are reserved. opfilter refuses a user save with a built-in UUID (`reservedRuleID`). A stored or MDM rule with a built-in UUID is listed and not enforced.
- A preset rule keeps the preset UUID. A user rule with a preset UUID that differs from the shipped definition shows "Out of date or edited". "Update to latest definition" writes the shipped definition.
- The `FAAPolicy` managed preference key is deprecated. opfilter still reads it, translates it to CEL and places it before `CELRules`. `CELEngineDecides` has no effect.
- `checkFAAPolicy`, the engine flag and shadow mode are removed. The `@objc` XPC selectors stay (AR-16). opfilter replies false or "not configured".
- A stored or MDM rule with a path that `PathPatternValidator` rejects is listed and not enforced.

## Consequences

- One rule model in storage, XPC, the app, MCP and enforcement.
- A rule with a path that is not valid (for example `/`) was enforced before. It is now listed and not enforced. The release note states this.
- An older app cannot decode the new `CELRuleSaveOutcomeKind.reservedRuleID`: its `init?(coder:)` returns nil. This is accepted because `ServiceBuildCompatibility` (the same-build check) keeps a mismatched app and opfilter from using new selectors.
- A user who needs the Santa export must export from the last release that has it.
- The empty `user_rules` table stays until a later migration drops it.
