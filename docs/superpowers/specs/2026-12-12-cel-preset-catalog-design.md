# CEL preset catalog — design

Status: Implemented
Date: 2026-12-12
Tracking: #208. Delivers the core of #216 (validator tool).

## Intent

Every built-in preset is a set of CEL rule definitions in JSON files in the repository. Each rule has a description, MITRE ATT&CK technique IDs and test cases. A fault in a preset file fails the build.

Why:

- After #207 the presets are still `FAARule` literals that go through `FAARuleTranslator`. A preset rule has an empty description, no MITRE IDs and no test cases, so the app shows less for a preset rule than for a user rule, and nothing proves that a preset decides as intended.
- The presets become data in the same CEL rule JSON format that users import, export and send through MCP. The files are an example of good rules.
- The validator that checks the files is a Swift command-line tool. Later the tool is packaged in `ClearanceKit.app`, signed, and given XPC access (#216). This work builds the tool so that it can grow into that.

## Goals

1. Each of the 26 presets is one JSON file under `Presets/`. Each of its 48 rules is a hand-written CEL rule definition with the same UUID as today.
2. Each rule has a non-empty description, at least one MITRE technique ID from the pinned catalog, and test cases.
3. A Swift command-line tool, `clearancekit-cli`, validates the files. The build runs the tool and fails on any fault: JSON, schema, CEL compile, failed test case, missing description, unknown MITRE ID, duplicate UUID or invalid path.
4. The tool writes the catalog as Swift source. The app, opfilter and the test target compile it. No preset JSON is parsed at run time.
5. At start, opfilter replaces a stored copy of a preset rule that equals the definition shipped before this change with the new definition. A copy that the user changed, or a copy from an older release, keeps "Out of date or edited".
6. The 2 built-in rules (`builtinCELRules`) get test cases.

## Non-goals

- Changing what a preset allows or denies. The hand-written CEL makes the same decisions as the translated rule. A tightening or a new allowed process is a separate change.
- Packaging the tool in `ClearanceKit.app`, signing, notarising, an "Install command-line tool" action, XPC access. These come later under #216.
- The #214 rule directory and "Synchronise".
- MDM rules and user App Protections (the wizard). These are not presets.
- A shared named list for the WebKit service signatures. The CEL language does not change.

## Anti-goals

- A preset rule that allows a process or event that the translated rule denies.
- A build that passes with a failed preset test case.
- A run-time parse path for preset JSON, or a run-time failure mode for a bad preset.
- A start upgrade that changes a rule the user edited.

## Decisions (owner)

| Question | Decision |
|---|---|
| Working tree | Work on `main` (pull `--ff-only`). |
| Process | Design, plan, then subagent build. |
| Stored copies of enabled presets | At start, opfilter upgrades a stored copy that equals the old translated definition. A changed copy keeps "Out of date or edited". |
| Where the definitions live | JSON files. A fault fails the build. |
| Validator | Swift command-line tool (approach 1). It must be Swift because it will be packaged in the `.app`, signed, and given XPC access later. |

## Approaches considered

1. **Swift validator tool run by the build (chosen).** A command-line tool target compiles `Shared/`. A script phase runs the tool, which checks everything and writes `PresetCatalog.generated.swift`. Every fault fails the build. Cost: one new target and a build order dependency.
2. **Python generator.** Checks only the JSON shape and fields. CEL compile errors and failed test cases fail the unit tests, not the build. The schema exists in two languages. Rejected: does not meet "a fault fails the build" and cannot become the #216 tool.
3. **Swift literals in `Shared/Presets/`.** No parse step, but the presets are not data in the rule format. Rejected by the owner.

## Design

### 1. Preset file format

One file per preset: `Presets/<preset id>.json` at the repository root. The folder is not inside `Shared/`, so the files are not copied as resources into any target.

```json
{
  "schemaVersion": 1,
  "id": "safari-data-protection",
  "appName": "Safari",
  "appBundlePath": "/Applications/Safari.app",
  "description": "Prevents other processes from reading Safari's cookies, history, and stored credentials. Only Safari itself may open files in its data directories.",
  "symbolName": null,
  "isExperimental": false,
  "rules": [ { <CEL rule JSON, the format CELRuleJSONCodec reads> } ]
}
```

- `rules` items use the CEL rule JSON format of #203 and #211 without change: `id`, `title`, `description`, `mitre`, `applies.path`, `applies.when`, `evaluate`, `authorizationSessionSeconds`, `doubleStarParentMatching`, `tests`.
- `appBundlePath` and `symbolName` may be `null`. A `null` `appBundlePath` puts the preset in "System Hardening", as today.
- The order of `Presets/*.json` in the app is fixed by a list file, `Presets/order.json` (array of preset IDs). The tool fails the build when the list and the files do not match. The order today is `builtInPresets` in `clearancekit/Configure/AppProtections/Presets/index.swift`.

### 2. Code that moves to `Shared/`

The tool needs the same decode, compile and test code as the app (#216 "one validation path"). These files are Foundation only and move from `clearancekit/Configure/CELRules/` to `Shared/CEL/`:

- `CELRuleJSONCodec.swift`, `CELRuleJSONError.swift`, `CELRuleJSONKeyScanner.swift`
- `MITRETechniqueCatalog.swift`, `MITRETechniqueCatalogData.swift`

`CELRuleTestRunner` and `CELRuleDefinitionCompiler` are already in `Shared/CEL/`. List every consumer of the moved files in the commit body (AR-55).

### 3. `clearancekit-cli` target

- macOS command-line tool target `clearancekit-cli`. It compiles `Shared/` and a new folder `cli/`. No AppKit, SwiftUI or SQLite.
- The check logic is domain code in `Shared/CEL/` (for example `PresetCatalogValidator`, `CELRuleFileValidator`): input is file bytes and a file name, output is a list of findings with file, JSON location (line) and text. The test target covers it. `cli/` holds only the adapter: arguments, file reads, output, exit codes.
- Commands:
  - `validate <file>...` — a rule file or a preset file: decode, compile, run tests, and the section 3 checks for a preset file. Exit `0` valid, `1` a file failed, `2` usage or I/O error. Each error line names the rule ID when the fault is in a rule. Directory arguments, `--format json` and cacheability or allow-risk output are not in this change (AR-07); #216 adds them.
  - `generate-presets --presets <dir> --previous <file> --output <swift file>` — validates every preset file and the order list, then writes the Swift catalog. Write the output only when its content changes (as "Generate Signing Identity" does), so the build does not recompile without need.
- Error output form: `<path>:<line>: error: <text>`, so Xcode shows each fault on the file.
- Checks for each preset rule (each one fails the build):
  1. The file decodes with `CELRuleJSONCodec`.
  2. Every CEL expression compiles; no compile failure of any kind (`.notEnforced` or `.deniesAllAccess`).
  3. `applies.path` passes `PathPatternValidator`.
  4. `description` is not blank; `title` is not blank.
  5. `mitre` has at least 1 ID. Each ID is in `MITRETechniqueCatalog` and its status is not deprecated or revoked.
  6. `tests` has at least 1 case that expects `deny` and at least 1 case that expects `allow` or `notApplicable`. Every case passes in `CELRuleTestRunner`. (Builder check: rule `7F541614-31BF-4525-803F-794C578771E5`, In-Memory Code Loading, allows no process, so it can have no `allow` case. A read on a write-only rule gives `notApplicable`.)
  7. The rule UUID is unique across all presets, and is not a `builtinCELRules` UUID.
  8. The preset `id` is unique.

### 4. Build integration

- Script phase "Generate Preset Catalog" in the `clearancekit`, `opfilter` and `clearancekitTests` targets, before `compile-sources`. Each target depends on `clearancekit-cli`.
- `input-paths`: the `Presets/` files. `output-paths`: `$(DERIVED_FILE_DIR)/PresetCatalog.generated.swift`.
- The generated file declares, in Swift values:
  - `let builtInPresetCatalog: [PresetDefinition]` in the order of `order.json`.
  - `let previousPresetRuleDefinitions: [UUID: CELRuleDefinition]` from the frozen file (section 6).
- `PresetDefinition` is a new `Shared/` value type: `id`, `appName`, `appBundlePath`, `description`, `symbolName`, `isExperimental`, `rules: [CELRuleDefinition]`. The app builds `AppPreset` from it. opfilter uses only the rules.
- CI runs `xcodebuild test -scheme clearancekitTests`, so CI builds the tool and runs the phase.

### 5. Rule content

- Each rule keeps its UUID, title (today the path) and `doubleStarParentMatching`.
- The CEL text is hand-written. It must make the same decisions as `FAARuleTranslator.definition(for:)` of today's `FAARule`, including the WebKit responsible-process branch. A test compares both over a matrix of processes (allowed signature, allowed path, allowed ancestor, unknown process, each WebKit service with an allowed, unknown and `null` responsible process) and events (read, write, each operation). Use the scenario approach that `BuiltinCELRulesDecisionTests` uses.
- The hand-written CEL must keep the #218 guard shape (`c ? a : b`, `c` reads only process fields), so that non-WebKit processes still cache. A test checks `readsResponsible` per rule.
- Test cases in each rule: at least one allowed process (allow), where the rule allows a process; one unknown process (deny); and for write-only rules a read by an unknown process (`notApplicable`). Add a WebKit case with an allowed responsible process where the rule allows an app that uses WebKit.
- Description: one or two sentences per rule: what the path holds and which processes may open it.
- MITRE IDs: proposed in the appendix. The owner checks the table in the design review. The build rejects an ID that is not in the catalog.

### 6. Start upgrade of stored copies

- `Presets/previous/translated-v1.json`: the exact definitions that ship today (`FAARuleTranslator.definition(for:)` of today's literals), keyed by UUID. Write this file once, from a test that encodes today's preset rules, and commit it before the literals are removed. A test pins that the file equals the translator output while the literals still exist.
- In opfilter at start, after the user rule migration of #207 and in the same style (`PolicyRepository`, one signed transaction, `TransactionOutcome` checked):
  - For each stored user CEL rule whose UUID is in `previousPresetRuleDefinitions`, and whose definition equals that frozen definition, write the new catalog definition in the same position.
  - A rule that differs from the frozen definition stays as it is.
  - If any user rule table is suspect, wait, as the #207 migration does.
  - Outcome enum, for example `PresetCopyUpgradeOutcome { nothingToUpgrade, upgraded(count:), waitingForSignatureResolution, failed }`, with a log line for each case. On rollback the state stays unchanged.
- The upgrade runs at each start, and again after a signature issue resolution commits (as its own signed transaction, after the resolution transaction). So a Mac that waited on a suspect table does not keep old copies until the next start. After the first upgrade no copy equals the frozen definition, so the later runs change nothing.

### 7. Code removed

- `clearancekit/Configure/AppProtections/Presets/*.swift` (the `FAARule` literals and `index.swift`).
- The "preset source literals" role of `FAARule` ends. `FAARule` keeps its other input roles.

### 8. Built-in rules

`builtinCELRules` (`Shared/FAAPolicy.swift`) get test cases, with the same check as section 3 run by a unit test. The storage rule (`5DCEA92F-…`, "Protect the ClearanceKit policy storage") has no MITRE ID today; it gets T1685 (Disable or Modify Tools; ATT&CK 20.1 revoked T1562.001 and replaced it with T1685). The built-in rules stay Swift values, because opfilter must have them before any file or build output.

## Testing

- Validator: fixtures for each check in section 3, each with the exact error text and line (AR-44).
- CLI adapter: exit codes `0`, `1`, `2` (one test each, through the domain validator and a fake file reader).
- Build fault: a manual check in the plan. Break one preset test case, build, and see the build fail with the file and line. Record the output in the commit body.
- Equivalence: section 5 matrix for all 48 rules.
- Start upgrade: real SQLite (AR-28): unchanged copy upgraded; edited copy kept; mixed; suspect table waits; rollback leaves state unchanged; second start changes nothing.
- App: "Out of date or edited" for a copy equal to the new definition is "Matches preset".

## Release note (text only)

- Each built-in preset rule now has a description, MITRE ATT&CK techniques and test cases.
- At first start, opfilter updates enabled preset rules that you did not change. Rules you changed show "Out of date or edited".

## Left to the builder

- Swift names of the validator types and the outcome enum.
- The exact test matrix rows, within section 5.
- The text of each description, within section 5.
- How the CLI target gets `SigningIdentity` (needed by `Shared/XPCProtocol.swift`): exclude the file from the target, or add the same generate phase.
- MITRE IDs per rule: use only the IDs from the preset row that fit the rule's path (for example T1098.004 only on an `authorized_keys` rule, T1539 only on a cookie rule). Another catalog ID may be used with a one-line reason in the commit body.

## Appendix: proposed MITRE technique IDs (owner to check)

| Preset | Proposed IDs |
|---|---|
| Safari, Chrome, Firefox | T1539 (Steal Web Session Cookie), T1555.003 (Credentials from Web Browsers), T1217 (Browser Information Discovery) |
| Mail | T1114.001 (Local Email Collection) |
| Messages, Signal, Slack, Discord, HEY | T1005 (Data from Local System); Slack and Discord also T1539 |
| Notes, Contacts, Calendar | T1005 |
| 1Password 7 and 8 | T1555.005 (Password Managers) |
| Mullvad VPN | T1552.004 (Private Keys), T1005 |
| Docker | T1552.001 (Credentials In Files) |
| AWS credentials | T1552.001 |
| SSH keys | T1098.004 (SSH Authorized Keys), T1552.004 |
| SSH config | T1098.004, T1546 (Event Triggered Execution) |
| Launch items | T1543.001 (Launch Agent), T1543.004 (Launch Daemon) |
| Cron | T1053.003 (Cron) |
| Password hashes | T1003 (OS Credential Dumping) |
| Keychain | T1555.001 (Keychain) |
| Spotlight importers | T1546 |
| Audio plug-ins | T1546 |
| In-memory code | T1620 (Reflective Code Loading) |
| Built-in: ClearanceKit policy storage | T1685 (Disable or Modify Tools; ATT&CK 20.1 revoked T1562.001 and replaced it with T1685) |

## As built

- MITRE: the appendix proposed T1562.001 for the storage rule. ATT&CK 20.1 revokes T1562.001. The storage rule maps to T1685 (Disable or Modify Tools), which is active.
- Validator: `PresetCatalogValidator` and the JSON codec also reject an unknown key, a value of the wrong type, a duplicate key, and an `order.json` entry that is a duplicate or not a string. The text of the codec errors moved to `CELRuleJSONErrorText`, so the app and the tool use one validation path.
- `validatePrevious` checks `Presets/previous/translated-v1.json`. The `generate-presets` command passes only valid rules to the writer. A duplicate UUID in the previous file fails the build, because it would trap at run time in opfilter.
- `validateRuleFile` runs checks 1 to 6 only. Check 7 (no built-in UUID) and the catalog-wide checks run in the catalog validation. The built-in rules run through `validateRuleFile`.
- Equivalence tests: each of the 48 rules has a test that compares the new CEL with the earlier rule over the union of both rules' lists and over near-miss processes. A token guard refuses an event field, a string function or a new comparison unless the earlier rule used it. The CEL text is token-identical to the earlier translated rules.
- MITRE choices outside the appendix: T1554 for the Chrome GoogleUpdater rule; T1005 for the Docker group container and the Mullvad rules; T1053.002 for `/private/var/at`. The Safari rules do not carry T1555.003.
- Build phase guard: `PresetCatalogBuildPhaseTests` fails when a `Presets/*.json` file is not in the `input-paths` of the "Generate Preset Catalog" phase of clearancekit, opfilter and clearancekitTests.
- Built-in rules have test cases.
- `clearancekit-cli` is not in the app bundle. It signs ad hoc. #216 adds bundling, signing and XPC.
- The start upgrade also runs after a signature resolution (`PresetCopyUpgradeOutcome`). A rolled-back #207 migration upgrades the copies one start later.
