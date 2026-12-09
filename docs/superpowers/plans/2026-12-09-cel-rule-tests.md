# CEL Rule Test Cases Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a rule author write test cases in the JSON of a user CEL rule, run them with the real CEL engine at each editor check, and block Save while a test case fails.

**Architecture:** The test cases are a new `tests` field of `CELRuleDefinition` (`Shared/CEL/`), so they travel through XPC and opfilter stores and signs them with the rule. opfilter never evaluates them. A pure domain runner in `Shared/CEL/` runs each test case through `CELPolicy` with the one compiled rule. The app codec reads and writes the user JSON form, and the editor state runs the runner after each passed compile.

**Tech Stack:** Swift, Swift Testing (`@Suite`, `@Test`, `#expect`), SwiftUI/AppKit for the editor view, SQLite for storage.

**Spec:** `docs/superpowers/specs/2026-12-09-cel-rule-tests-design.md`

## Global Constraints

- Build and test: `xcodebuild test -scheme clearancekitTests -destination 'platform=macOS'`.
- Every rule in `docs/architecture-rules.md` applies. Cite AR IDs in commit bodies where a rule drove a choice.
- `Shared/` code imports no infrastructure framework (AR-01). No clock, randomness or I/O in the runner (AR-02).
- `CELRuleDefinition.tests` is never optional (CLAUDE.md: no `nil` collection). Absent key decodes as `[]`; encode writes the key only when the array is not empty.
- An absent `tests` key is the one named compatibility default (AR-16, AR-17). Use `decodeIfPresent`, never `try?`.
- Enum values persist as strings (AR-15).
- Test case operations: only `open`, `unlink`, `create`, `truncate`, `readdir` are accepted. The list comes from `FileOperation` in `Shared/`, not a second hand-written list (AR-48).
- User JSON values: `access` is `READ` or `WRITE`; `expect` is `ALLOW`, `DENY`, `REQUIRE_AUTHORIZATION` or `NOT_APPLICABLE`.
- The 64 KiB joined-document limit includes the test cases.
- No new dependency (AR-51). Fakes are named `Fake…`.
- Commit messages: Conventional Commits, end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Write each commit separately; do not push.

## Review Focus

1. A test case with `"name": ""` — the editor names it by index, the same as an absent name. Test in Task 6.
2. `event.path` that is not absolute (`"Documents/a.txt"`, `"~/a.txt"`) — `invalidValue` at `tests[n].event.path`, not a silent `NOT_APPLICABLE`. Test in Task 4.
3. A duplicate key inside a test case object — `duplicateKey` with the full path `tests[0].event.path`. Test in Task 4.
4. A rule that checks `responsible == null` with a test case that has no responsible process — the runner gives the rule's decision, not a run failure. Test in Task 3.
5. An existing stored rule with no `tests` key keeps a valid signature after the upgrade. Test in Task 2.

---

### Task 1: Move `FileOperation` to `Shared/` and name its path count

**Files:**
- Create: `Shared/FileOperation.swift`
- Modify: `opfilter/Filter/FileAuthTypes.swift` (remove the `FileOperation` enum, lines 8-21)
- Test: `Tests/FileOperationTests.swift`

**Interfaces:**
- Produces: `enum FileOperation: String, CaseIterable, Codable` (cases and raw values unchanged); `enum FileOperationPathCount { case onePath, twoPaths }`; `var pathCount: FileOperationPathCount` on `FileOperation`.

- [ ] **Step 1: Write the failing test** — `@Suite("File operation")`, `@Test("one-path operations are open, unlink, create, truncate and readdir")`: `#expect(FileOperation.allCases.filter { $0.pathCount == .onePath } == [.open, .unlink, .create, .truncate, .readdir])`. Second test pins the two-path list: `[.rename, .link, .copyfile, .exchangedata, .clone]` (AR-48: pin the source once with literals).
- [ ] **Step 2: Run the test; expect a build failure on `pathCount`.**
- [ ] **Step 3: Move the enum unchanged to `Shared/FileOperation.swift`, add `Codable`, `FileOperationPathCount` and `pathCount`.** The two-path cases are exactly those for which `ESInboundAdapter.dispatchFileAuth` passes a `secondaryPath`.
- [ ] **Step 4: Run the full suite; expect PASS.**
- [ ] **Step 5: Commit** — `refactor(shared): move FileOperation to Shared and name its path count`.

### Task 2: Test case model and the `tests` field of `CELRuleDefinition`

**Files:**
- Create: `Shared/CEL/CELRuleTestCase.swift`
- Modify: `Shared/CEL/CELRuleDefinition.swift`; every `CELRuleDefinition(` call site (production: `CELRuleJSONCodec.swift`, `CELRuleTemplate.swift`, `TranslatedRuleDisplay.swift`, `ManagedCELRuleParser.swift`, `SuspectRuleLockdown.swift`; about 30 test files — find them with `grep -rn "CELRuleDefinition(" --include=*.swift .`)
- Test: `Tests/CELRuleDefinitionTests.swift`, `Tests/DatabaseTests.swift`

**Interfaces:**
- Produces:
  - `struct CELRuleTestProcess: Equatable, Sendable, Codable { let path: String; let teamID: String; let signingID: String; let ancestors: [CELRuleTestAncestor] }`
  - `struct CELRuleTestAncestor: Equatable, Sendable, Codable { let path: String; let teamID: String; let signingID: String }`
  - `struct CELRuleTestEvent: Equatable, Sendable, Codable { let path: String; let access: CELRuleTestAccess; let operation: FileOperation }`
  - `enum CELRuleTestAccess: String, Equatable, Sendable, Codable { case read, write }`
  - `enum CELRuleTestOutcome: String, Equatable, Sendable, Codable { case allow, deny, requireAuthorization, notApplicable }`
  - `struct CELRuleTestCase: Equatable, Sendable, Codable { let name: String?; let event: CELRuleTestEvent; let process: CELRuleTestProcess; let responsible: CELRuleTestProcess?; let expected: CELRuleTestOutcome }`
  - `CELRuleDefinition.tests: [CELRuleTestCase]`, a new last `init` parameter `tests:` with no default value.
  - Internal Codable key of the field: `tests`.

- [ ] **Step 1: Characterise before the change.** In `CELRuleDefinitionTests`, add `@Test("a definition with no test cases encodes the same JSON as before the tests field")`: encode the existing `definition()` fixture with `JSONEncoder` and `.sortedKeys`, and `#expect` equality with a literal JSON string. Capture the literal from the current code. Run it; expect PASS. Commit: `test(cel): pin the encoded JSON of a CEL rule definition`.
- [ ] **Step 2: Write the failing tests.**
  - `"a definition with test cases encodes the pinned keys and values"` — one full test case (name, event with `.write` and `.open`, process with one ancestor, responsible with no ancestors, `.requireAuthorization`); `#expect` a literal `.sortedKeys` JSON string (AR-15).
  - `"a stored definition without a tests key decodes with no test cases"` — decode the Step 1 literal; `#expect(decoded.tests == [])` (AR-16).
  - `"an empty tests array is not encoded"` — `#expect(!json.contains("\"tests\""))`.
  - Extend `"internal Codable round trip keeps every field"` with a test case.
  - `DatabaseTests`: `"a CEL rule with test cases saves and loads with a valid signature"` against real SQLite (AR-28), using the existing CEL rule save/load test as the pattern; `#expect` the loaded definitions equal the saved ones and the load result reports no signature issue.
- [ ] **Step 3: Run; expect build failures.**
- [ ] **Step 4: Implement the types and the field.** `encode(to:)`: `if !tests.isEmpty { try container.encode(tests, forKey: .tests) }`. `init(from:)`: `tests = try container.decodeIfPresent([CELRuleTestCase].self, forKey: .tests) ?? []` with a comment naming AR-16 (an opfilter or a stored row from before this field has no key). `CELRuleTestProcess` decodes an absent `ancestors` as `[]` in the same way, encodes it always. `withAppliesConditionIssue` and `lockedDown` keep `tests`. Update every call site: production builders other than the codec pass `tests: []`; the codec passes `[]` until Task 4.
- [ ] **Step 5: Run the full suite; expect PASS, including the Step 1 test unchanged.**
- [ ] **Step 6: Commit** — `feat(cel): store test cases with a CEL rule definition`. Body lists every consumer of `CELRuleDefinition` (AR-55).

### Task 3: Test runner

**Files:**
- Create: `Shared/CEL/CELRuleTestRunner.swift`
- Test: `Tests/CELRuleTestRunnerTests.swift`

**Interfaces:**
- Consumes: `CELRuleTestCase`, `CELRuleTestOutcome` (Task 2); `CELPolicy(rules:).decide(_:)`, `CELPolicyRequest`, `CELProcessFacts`.
- Produces:
  - `enum CELRuleTestResult: Equatable, Sendable { case passed; case failed(actual: CELRuleTestOutcome); case runFailed(CELError) }`
  - `enum CELRuleTestRunner { static func run(_ tests: [CELRuleTestCase], against rule: CELRule) -> [CELRuleTestResult] }` — one result per test case, same order.

- [ ] **Step 1: Write the failing tests.** Build rules with `CELRuleDefinitionCompiler.compile(_:source: .user)`. One `@Test` each, literal values:
  - allow, deny and require authorization from `evaluate` give `.passed` when expected.
  - an event path outside `applies.path` gives `.passed` for `.notApplicable`.
  - `applies.when` `access == WRITE` with a `READ` event gives `.passed` for `.notApplicable`.
  - expected `.allow`, rule denies → `.failed(actual: .deny)`.
  - rule reads `responsible.signature`, test case has no responsible → `.runFailed` with the `CELError` that `CELEvaluationContext` reports (`"responsible process is null"`).
  - rule `responsible == null ? ALLOW : DENY`, no responsible → `.passed` for `.allow` (Review Focus 4).
  - rule `process.ancestors.exists(a, a.signing_id == 'com.apple.xpc.launchd') ? ALLOW : DENY` with that ancestor → `.passed` for `.allow`; the same rule with no ancestors → `.failed(actual: .deny)`.
  - the same check for `responsible.ancestors` with the responsible ancestors of the test case.
  - three test cases give three results in input order.
- [ ] **Step 2: Run; expect build failure.**
- [ ] **Step 3: Implement `run(_:against:)`.** The ancestry closures return the test case ancestors as `CELProcessFacts`; `CELPolicy` calls them only when the rule reads ancestors. Per test case, build `CELPolicyRequest(path:secondaryPath: nil, reach: .singlePath, access:, operation: event.operation.rawValue, process:, responsible:, processAncestors: { … }, responsibleAncestors: { … })` and call `CELPolicy(rules: [rule]).decide`. Map `.noRuleApplies` → `.notApplicable`, `.decided(verdict)` → `verdict.decision`, `.failed(error, _)` → `.runFailed(error)`. Compare with `expected`.
- [ ] **Step 4: Run; expect PASS.**
- [ ] **Step 5: Commit** — `feat(cel): run the test cases of a CEL rule against the compiled rule`.

### Task 4: Codec — user JSON form of `tests`

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONCodec.swift`
- Test: `Tests/CELRuleJSONCodecTests.swift`, `Tests/CELRuleJSONCodecJoinTests.swift`, `Tests/CELRuleEditorDocumentTests.swift`

**Interfaces:**
- Consumes: Task 2 types; `FileOperation.pathCount` (Task 1).
- Produces: `tests` in `topLevelKeys`; key sets for a test case (`name`, `event`, `process`, `responsible`, `expect`), an event (`path`, `access`, `operation`), a process (`path`, `teamID`, `signingID`, `ancestors`) and an ancestor (`path`, `teamID`, `signingID`). Encoded `UserDocument` and `MetadataDocument` gain `tests` (omitted when empty) in the user form: `access` as `READ`/`WRITE`, `expect` as `ALLOW`/`DENY`/`REQUIRE_AUTHORIZATION`/`NOT_APPLICABLE`.

- [ ] **Step 1: Write the failing tests** in `CELRuleJSONCodecTests` (literal JSON inputs, exact errors):
  - a full test case decodes to the exact `CELRuleTestCase`.
  - each required key absent → `.missingField(path:)`: `tests[0].event`, `tests[0].event.path`, `tests[0].event.access`, `tests[0].event.operation`, `tests[0].process`, `tests[0].process.path`, `tests[0].process.teamID`, `tests[0].process.signingID`, `tests[0].expect`.
  - unknown key → `.unknownKey(path:)` at `tests[0].nme`, `tests[0].event.acess`, `tests[0].process.team`, `tests[0].process.ancestors[0].pid`.
  - `"access": "write"` → `.invalidValue(path: "tests[0].event.access", …)`; `"operation": "rename"` → `.invalidValue(path: "tests[0].event.operation", …)`; `"expect": "allow"` → `.invalidValue(path: "tests[0].expect", …)`.
  - `"path": "Documents/a.txt"` and `"~/a.txt"` → `.invalidValue(path: "tests[0].event.path", …)` (Review Focus 2).
  - `"tests": {}` → `.wrongType(path: "tests", expected: .array)`; `"name": 3` → `.wrongType(path: "tests[0].name", expected: .string)`.
  - duplicate `path` in `tests[0].event` → `.duplicateKey(path: "tests[0].event.path")` (Review Focus 3).
  - `tests` absent and `"tests": []` both give `tests == []`.
  - encode then decode gives the same definition.
  - Join tests: every new input gives the same result through `decodeCompiled(_:)` and `decodeCompiled(metadata:appliesWhen:evaluate:)`.
  - Editor document: split then join keeps the test cases; "Move to CEL editors" keeps a pasted `tests` key in the metadata text.
- [ ] **Step 2: Run; expect failures.**
- [ ] **Step 3: Implement** in `buildDefinition` with the existing typed helpers plus small helpers for an object at a path, an array at a path and an enumerated string at a path. `invalidValue` reasons name the accepted values, for example `"\"rename\" is not one of open, unlink, create, truncate, readdir"`, built from `FileOperation.allCases.filter { $0.pathCount == .onePath }`. Check unknown keys in each nested object with the full path.
- [ ] **Step 4: Run the full suite; expect PASS.**
- [ ] **Step 5: Commit** — `feat(app): read and write test cases in the CEL rule JSON`.

### Task 5: Key scanner — offset of a `tests` element

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONKeyScanner.swift`; `CELRuleJSONCodec.swift` (make `lineAndColumn(of:in:)` reachable, for example as `static func lineAndColumn(ofUTF8Offset:in:)`)
- Test: `Tests/CELRuleJSONKeyScannerTests.swift` (create if absent)

**Interfaces:**
- Produces: `static func offsetOfElement(_ index: Int, inTopLevelArray key: String, in text: String) -> Int?` — the UTF-8 byte offset of the first byte of the element (`{`), or `nil` when the key or the index is absent.

- [ ] **Step 1: Write the failing tests:** element 0 and element 2 of a pretty-printed `tests` array give the literal offsets of their `{`; a `"tests"` string inside a description value is not matched; a nested `tests` key inside a test case object is not matched; index past the end gives `nil`; text with an emoji before the array gives the UTF-8 offset.
- [ ] **Step 2: Run; expect failure.**
- [ ] **Step 3: Implement** on the existing scanner frames (only depth-1 keys match).
- [ ] **Step 4: Run; expect PASS.**
- [ ] **Step 5: Commit** — `feat(app): find the position of a test case in the rule JSON`.

### Task 6: Editor state — run the test cases at each check

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONEditorState.swift`
- Test: `Tests/CELRuleJSONEditorStateTests.swift`

**Interfaces:**
- Consumes: `CELRuleTestRunner.run(_:against:)` (Task 3); `offsetOfElement` and `lineAndColumn(ofUTF8Offset:in:)` (Task 5).
- Produces:
  - `struct CELRuleEditorTestReport: Equatable { let index: Int; let label: String; let expected: CELRuleTestOutcome; let result: CELRuleTestResult; let location: CELRuleEditorErrorLocation }` — `label` is the name, or `"tests[\(index)]"` when the name is absent or empty. `location` is `.metadata(line:column:)` of the element when found, otherwise `.field(path: "tests[\(index)]")`.
  - `CELRuleEditorCheck.testReports: [CELRuleEditorTestReport]` and `var failedTestReports: [CELRuleEditorTestReport]`.
  - `definitionToSave` returns the definition only when the check passed and `failedTestReports` is empty. `copyableJSON` needs only a passed check.

- [ ] **Step 1: Write the failing tests:**
  - a failing test case: `definitionToSave == nil`, `copyableJSON != nil`, one failed report with `expected` and `.failed(actual:)` exact values.
  - all test cases pass: `definitionToSave` equals the definition with the test cases.
  - `checkForSave()` after a text change that makes a test case fail returns `nil`.
  - the failed report label is the name; with `"name": ""` and with no name, the label is `tests[1]` (Review Focus 1).
  - the failed report location is `.metadata(line:column:)` of the `{` of that element (literal line and column).
  - the cost values and the cacheability hint of a check with a failed test case equal those of the same rule without tests.
- [ ] **Step 2: Run; expect failure.**
- [ ] **Step 3: Implement** in `checkedState(of:)`: after the ID check, run the test cases against `compiled.rule` and build the reports. A rule with no test cases has no reports.
- [ ] **Step 4: Run the full suite; expect PASS.**
- [ ] **Step 5: Commit** — `feat(app): run the CEL rule test cases at each editor check and block Save on a failure`.

### Task 7: Editor view and documents

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONEditorView.swift`; `docs/superpowers/specs/2026-12-09-cel-rule-tests-design.md` (Status, "As built"); `docs/superpowers/specs/2026-12-09-cel-rule-editor-design.md` (one line under Non-goals pointing to the new spec)

- [ ] **Step 1: Show the reports.** Under the metadata area, from `displayedCheck`: one line for each failed report (label, expected, actual result or the engine error text from `CELRuleJSONErrorText`), or one line with the count of passed test cases when none failed and there is at least one. The metadata `errorMark` uses the first failed report's `location` when the check passed and has a failed report. The Save button uses `definitionToSave`. Product copy is the builder's call.
- [ ] **Step 2: Build; run the full suite; expect PASS.**
- [ ] **Step 3: Check by hand** in the app, or with a hosted-view harness when the screen cannot be captured: a failing test case shows its line and the red underline at its `tests[n]` object; Save is disabled; Copy JSON is enabled; fixing the expectation enables Save. Record the outcome in the spec "As built" section; state any check that did not run.
- [ ] **Step 4: Commit** — `feat(app): show the CEL rule test results in the editor`.
