# CEL Rule Test Cases — Design

**Status:** Built
**Date:** 2026-12-09
**Issue:** #211 (depends on #203 and #206; tracking: #208)

## Intent

A rule author writes test cases inside the JSON of a user CEL rule. Each test case gives one event and the result that the author expects from the rule. The test cases record the intended behaviour of the rule next to the rule. The app runs them with the real CEL engine at each check, so a change that breaks the intended behaviour is visible before Save, and Save is not available while a test case fails.

## Goals

- An optional `tests` array in the user rule JSON.
- Each test case gives an event (path, access, operation), a process (path, team ID, signing ID, optional ancestors), an optional responsible process (with optional ancestors), an optional name, and the expected result: `ALLOW`, `DENY`, `REQUIRE_AUTHORIZATION` or `NOT_APPLICABLE`.
- The editor runs every test case at each check. The editor shows each failed test case with its name (or its index when it has no name), the expected result and the actual result.
- Save is not available while a test case fails.
- The test cases are a field of the rule. opfilter stores them in the signed `user_cel_rules` table with the rule. Copy JSON includes them.

## Non-goals

- Test cases in MDM rules (owner decision). `ManagedCELRuleParser` does not change.
- Generated test cases for translated `FAARule`s (owner decision). The translated JSON view does not change.
- Test cases for operations on two paths (`rename`, `link`, `copyfile`, `exchangedata`, `clone` with a secondary path) or for operations on a whole folder (`OperationReach.subtree`). A test case has one path and uses `OperationReach.singlePath`.
- The decision of the whole policy. A test case checks the decision of its own rule only. The global allowlist, other CEL rules, MDM rules, translated `FAARule`s and the jail do not take part.
- Tests against recorded events from the event log.
- Running the test cases in opfilter.

## Anti-goals

- Test cases on the AUTH path. opfilter decodes and stores the `tests` field and never evaluates it. `CELRule` (the compiled form that `CELPolicy` uses) does not hold the test cases.
- A change to the signature of an existing stored rule. A rule with no test cases encodes the same JSON as before this work, so `canonicalJSON` of `user_cel_rules` does not change for existing rows.
- A test runner that gives a different decision from opfilter for the same event. The runner uses `CELPolicy` with the compiled rule from `CELRuleJSONCodec`, the same code path that opfilter uses.
- A test case that passes because of a typo. Unknown keys, unknown operation names, unknown expected results and unknown access values are errors.

## Constraints

- `CELRuleJSONCodec` is the only place that decodes user rule JSON. It does the strict key scan, the duplicate-key scan, the 64 KiB size limit and the nesting limit. The 64 KiB limit applies to the joined document, test cases included. The nesting limit (32) is not reached by the test case format.
- AR-15: `CELRuleDefinition` crosses XPC and is stored, so the encoded keys of the new field are pinned by a test.
- AR-16 and AR-17: the app and opfilter can run different versions. An absent `tests` key decodes as no test cases. This is a named compatibility default, with a comment and a test that decodes a stored definition without the key.
- AR-55: `CELRuleDefinition` is in `Shared/`. The PR lists every consumer.
- AR-01: the test runner is domain code in `Shared/CEL/` with no framework import.
- `FileOperation` (the operation names) is in `opfilter/Filter/FileAuthTypes.swift`. The app needs the same list to check a test case operation (AR-48). The enum moves to `Shared/` with no change to its cases or raw values.

## Approaches considered

| Option | Trade-off |
|---|---|
| **1. A `tests` field on `CELRuleDefinition`** | The test cases travel with the rule through XPC and are stored and signed with it. Copy JSON includes them. opfilter does not read them. **Chosen by the owner.** |
| 2. App-only storage, keyed by rule ID | No opfilter change. The test cases are not signed, Copy JSON needs extra code, and the test cases are lost when the app settings are removed. Not "stored with the rule". |
| 3. A separate signed table in opfilter | `CELRuleDefinition` does not change, but the work adds a migration, a second signed table and a second XPC path, with no gain over option 1. |

Where the author edits the test cases (builder's call, stated to the owner): the `tests` key in the existing metadata JSON text of the editor. A fourth editor area was considered and not chosen, because the test cases then move away from the JSON that the author copies.

## Design

### 1. JSON format

The `tests` key is a top-level key of the user rule JSON. It is optional. An absent key and an empty array both mean no test cases.

```json
"tests": [
  {
    "name": "Finder may write",
    "event": { "path": "/Users/me/Documents/Protected/a.txt", "access": "WRITE", "operation": "open" },
    "process": {
      "path": "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
      "teamID": "apple",
      "signingID": "com.apple.finder",
      "ancestors": [
        { "path": "/sbin/launchd", "teamID": "apple", "signingID": "com.apple.xpc.launchd" }
      ]
    },
    "responsible": { "path": "…", "teamID": "…", "signingID": "…", "ancestors": [] },
    "expect": "ALLOW"
  }
]
```

| Key | Required | Value |
|---|---|---|
| `name` | no | string. An absent name shows as the index. |
| `event.path` | yes | string, an absolute path |
| `event.access` | yes | `READ` or `WRITE` (the CEL constant names) |
| `event.operation` | yes | one `FileOperation` raw value that opfilter sends with one path: `open`, `unlink`, `create`, `truncate`, `readdir`. The two-path operations (`rename`, `link`, `copyfile`, `exchangedata`, `clone`) give `invalidValue`, because opfilter never decides them with one path. (Builder-check ruling, builder's call.) The list comes from one property of `FileOperation` in `Shared/`, not from a second hand-written list (AR-48). |
| `process.path`, `process.teamID`, `process.signingID` | yes | string. An empty string is allowed, as for an unsigned process. |
| `process.ancestors` | no | array of `{path, teamID, signingID}`. Absent means no ancestors. The order is the order that opfilter passes to `CELEvaluationContext`. |
| `responsible` | no | the same shape as `process`. Absent means the event has no responsible process (`responsible` is `null` in CEL). |
| `expect` | yes | `ALLOW`, `DENY`, `REQUIRE_AUTHORIZATION` or `NOT_APPLICABLE` |

Unknown keys at any level of a test case give the existing `unknownKey` error with the full key path, for example `tests[2].event.acess`. A wrong type gives `wrongType`, and an unknown enumerated value gives `invalidValue`, each with the key path.

### 2. Domain model (`Shared/CEL/`)

- New value types for one test case: the event, the two process descriptions with ancestors, the optional name and the expected result. The builder names them within AR-08.
- The expected result is an enum with four cases: allow, deny, require authorization, not applicable.
- `CELRuleDefinition` gets a `tests` property, an array, never optional (CLAUDE.md: no `nil` collection).
  - `encode(to:)` writes the `tests` key only when the array is not empty. A rule with no test cases encodes the same JSON as before, so existing signatures stay valid.
  - `init(from:)` uses `decodeIfPresent` and an empty array for an absent key. The comment names AR-16; a test decodes a definition JSON without the key.
  - The internal Codable form uses strings for enum values (AR-15). A pinning test fixes the encoded keys and values of a definition with one full test case.
- `FileOperation` moves from `opfilter/Filter/FileAuthTypes.swift` to `Shared/`, unchanged.

### 3. Codec (`CELRuleJSONCodec`, app)

- `tests` joins `topLevelKeys`. New key sets for a test case, its event and its process descriptions.
- `buildDefinition` reads the test cases with the same typed helpers (`requiredString`, `optionalString`, and new ones for arrays and objects) and the same error paths (`tests[n].…`).
- `UserDocument` and `MetadataDocument` encode `tests` when the array is not empty, in the user JSON format of section 1. The split puts the test cases in the metadata text; the join reads them from the metadata text. "Move to CEL editors" keeps a pasted `tests` key in the metadata text.
- The decode stays one pipeline for both entries (`decodeCompiled(_:)` and `decodeCompiled(metadata:appliesWhen:evaluate:)`), so the strict checks cannot drift.

### 4. Test runner (`Shared/CEL/`)

- Input: the compiled `CELRule` and the definition's test cases. Output: one result for each test case, in order.
- For each test case the runner builds a `CELPolicyRequest` with `secondaryPath: nil`, `reach: .singlePath`, the access, the operation raw value, the process facts, the responsible facts, and ancestry closures that return the test case ancestors. It calls `CELPolicy(rules: [rule]).decide(_:)`.
- Mapping: `.noRuleApplies` → not applicable; `.decided` → its `CELDecision`; `.failed(error, _)` → a run failure with the `CELError`. A run failure is a failed test case whatever the expected result, and the editor shows the engine error. Note: in opfilter a `.failed` decision denies; the test case still reports it as a run failure, not as `DENY`, so the author sees the cause.
- Result per test case: passed, failed with the actual result, or failed with the run error.
- No I/O, no clock, no randomness (AR-02).

### 5. Editor (app)

- The check runs the test runner after a passed compile. The check result holds the compile result and the test results.
- A failed test case does not remove the cost lines, the cacheability note or the MITRE names: those come from the compile, which passed.
- Under the metadata area, the editor shows one line for each failed test case: the name or `tests[n]`, the expected result and the actual result or the run error. When all test cases pass, the editor shows the count of test cases that passed. Product copy is left to the builder.
- Each failed test case marks the start of its `tests[n]` object in the metadata text with the existing red underline and red line number, when the position can be found. The builder may extend `CELRuleJSONKeyScanner` to give the offset of an array element. When the position cannot be found, the line under the area is the only mark.
- Save is enabled only when the last check passed the compile and every test case passed. Save runs the check again on the current texts, as today, and saves only when that check passes the compile and every test case.
- Copy JSON is enabled when the last check passed the compile, also when a test case fails, so the author can share a rule while the author works on it.

### 6. opfilter

- No code change beyond the moved `FileOperation` and the new field. opfilter decodes the field, stores it, signs it with the rule and sends it back in the rule list stream. opfilter never evaluates it.
- No migration: the rule is stored as JSON text in an existing column.

## Testing

- **Codec:** a full test case decodes to the expected values; each required key, when absent, gives `missingField` with its path; an unknown key in each object gives `unknownKey` with its path; an unknown `access`, `operation` or `expect` gives `invalidValue`; a wrong type gives `wrongType`; `tests` absent and `tests: []` both give no test cases; encode then decode gives the same definition; split then join keeps the test cases.
- **Codec parity:** the full-document entry and the join entry give the same result for every new input.
- **Definition encoding:** a pinning test of the encoded keys and values with one full test case (AR-15); a definition with no test cases encodes byte for byte as before (literal expected JSON); a stored definition JSON without `tests` decodes (AR-16).
- **Runner:** one literal case for each expected result (allow, deny, require authorization, not applicable by path, not applicable by `applies.when`); a mismatch reports the actual result; a rule that reads `responsible` with no responsible process in the test case reports the run error; a rule that reads ancestors gets the test case ancestors; a rule that does not read ancestors never calls the ancestry closure (AR-47).
- **Editor state:** a failed test case disables Save and keeps Copy JSON enabled; a passed set enables Save; Save re-runs the test cases on the current texts; the failure line names the test case by name and by index.
- **Database:** a rule with test cases saves and loads with a valid signature against real SQLite (AR-28); an existing row without test cases keeps its signature.
- The AppKit underline of a failed test case is checked by hand.

## Risks

- **Older opfilter with a newer app.** An opfilter from before this work ignores the unknown `tests` key, so the rule is stored without its test cases. The app shows the rule from the opfilter rule list stream, so the missing test cases are visible to the author when the author opens the rule again. No extra code.
- **opfilter downgrade (owner decision: out of scope).** `Database.swift` signs `user_cel_rules` over the rules decoded and encoded again. An opfilter from before this work drops the `tests` key in that step, so the content does not match the stored signature. opfilter reports a signature issue and enforces each rule with test cases as deny-all (`SuspectRuleLockdown`) until the user resolves the issue. The earlier `appliesConditionIssue` field has the same risk. No extra code.
- **Older app with a newer opfilter (owner decision: out of scope).** An app from before this work drops the `tests` key when it reads the rule list. A save from that app stores the rule with no test cases, and no message says so. No extra code.
- **Document size.** Test cases with long ancestor chains count against the 64 KiB limit of the joined document. The limit error already names the document size.

## Left to the builder

- Type and file names beyond those named here, within AR-08.
- Product copy for the test result lines.
- How `CELRuleJSONKeyScanner` finds the offset of `tests[n]`, or whether the line under the area is the only mark.
- Confirm the ancestor order from the opfilter code and state it in the format table of the doc.

## As built

- A rule cannot read a field of `responsible` without a null check. The type checker rejects it (`Tests/CELConformanceTests.swift:134`). The run failure in the Testing section cannot occur with a compiled rule. The runner test for `.runFailed` uses a fake expression.
- Unknown keys inside a test case are reported after the top-level value errors. The full-document entry and the join entry give the same order.
- Only the app codec builds test cases. The stored form accepts any `FileOperation`. The codec rejects two-path operations on decode.
- A passed test case has the report location `.field(path: "tests[n]")`. The editor does not show it.
- Editor copy: a failed test case shows `<name or tests[n]>: expected DENY, got ALLOW.` in red under the Rule JSON area. When all test cases pass, one grey line shows `<n> test cases passed.` The status line beside Save shows `Fix the failed test cases to save the rule.` when the compile passed and a test case fails.
- Manual check, by an off-screen render of the real view in an `NSHostingView`, with three test cases (two failed) and with two passed test cases. Result: the failed run shows both lines, the red line number 12 and a red mark at the `{` of `tests[0]`, a disabled Save and an enabled Copy JSON. The passed run shows the count line and an enabled Save. The render does not show the second failed test case mark (only the first failed report is marked).
- Not checked: typing in the running app to change the expectation and enable Save. The state tests cover that change; the render covers each end state. No screen capture of the running app.
- The Testing item "a rule that does not read ancestors never calls the ancestry closure" has no runner test. The runner builds its closures from the test data, so no failing fake can be injected. The lazy ancestry read belongs to `CELPolicy`, and its own tests cover it.
- The Database item "an existing row without test cases keeps its signature" is covered at the encoding level by the literal pin `definitionWithoutTestCasesEncodesPinnedJSON`, because `canonicalJSON` encodes through `encode(to:)`.
- A test case may combine an access and an operation that opfilter never sends together (for example `unlink` with `READ`). The result is correct for the described event. No check rejects such combinations.
- `lockedDown` keeps the test cases of the original rule. Nothing reads them.
- A test case path is compared exactly as written. Endpoint Security sends resolved paths (for example `/private/tmp/...`), so a test case on `/tmp/...` does not describe the event that opfilter sees.
