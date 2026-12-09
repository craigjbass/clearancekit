# CEL Rule Editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the #203 one-area JSON rule screen with a rule editor: metadata JSON plus two syntax-highlighted CEL editors with line numbers, a live check with error positions, cost and cacheability, and MITRE technique names.

**Architecture:** Pure value types in the app (`CELRuleEditorDocument`, `CELRuleJSONEditorState`, error location, position mapping, highlight classification, MITRE catalog) carry all logic and have unit tests. `CELRuleJSONCodec` gains a join entry that shares its strict pipeline with the full-document entry. One AppKit `NSViewRepresentable` code editor with a line-number ruler shows the three texts. `Shared/CEL/CELLexer` gains a highlight scan. opfilter and XPC do not change.

**Tech Stack:** Swift, SwiftUI, AppKit (`NSTextView`, `NSRulerView`, TextKit 1), Swift Testing, Python 3 standard library (generator script only).

**Spec:** `docs/superpowers/specs/2026-12-09-cel-rule-editor-design.md`

## Global Constraints

- Read `CLAUDE.md` and `docs/architecture-rules.md`. Every AR rule is mandatory.
- No new Swift package or pip requirement (AR-51). The generator script uses the Python standard library only and runs with `python3 -I`.
- `Shared/` files do not import `AppKit` or `SwiftUI` (AR-01).
- No change to opfilter, `XPCProtocol.swift`, `FolderOpenEvent` or the JSON rule key names.
- Document size limit: the sum of the UTF-8 byte counts of the three texts is at most 65,536 (`maximumDocumentBytes`).
- Live check delay: 300 ms after the last change.
- Cost limit values: `CELCostLimit.faaRule` (10,000 fixed, 1,000 per ancestor).
- Typing target: lex, highlight and ruler redraw for one key press take at most 16 ms on a 64 KiB CEL text in a Release build.
- Every text substitution stays off in every editor area (smart quotes, dashes, text replacement, spelling correction, link detection, smart insert/delete, continuous spell check).
- Fakes are named `Fake…`. Tests use `@Suite` / `@Test` / `#expect` and assert exact literal values (AR-44).
- New app view files go in the `clearancekitTests` exclusion list in `clearancekit.xcodeproj/project.xcproj`, like the existing views.
- Test command: `xcodebuild test -scheme clearancekitTests -destination 'platform=macOS'`. One suite: add `-only-testing:clearancekitTests/<SuiteStructName>`.
- The user chose to work directly on `main`. Commit after each task. Do not push.

## Review Focus

1. **CRLF line endings in pasted CEL.** The CEL lexer counts `\r` as a column; the JSON position counts `"\r\n"` as one `Character`. Expect the error mark on the correct character. Test: Task 3.
2. **Emoji and combining marks inside CEL strings.** Scalar offsets differ from UTF-16 offsets. Expect highlight spans and error marks on the correct characters. Tests: Task 3 and Task 5.
3. **Whitespace-only `applies.when` editor.** Expect the rule to have no condition, not a parse error. Test: Task 1.
4. **Save pressed before the 300 ms live check runs.** Expect Save to check the current texts, never a stale result. Test: Task 4.
5. **A pasted full rule whose `evaluate` is not a string.** Expect the normal wrong-type error and no "Move to CEL editors" action. Test: Task 2.

---

### Task 1: Codec join entry and metadata encoding

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONCodec.swift`
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONError.swift`
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONEditorState.swift` (only `CELRuleJSONErrorText.message(for:)`, new case)
- Test: `Tests/CELRuleJSONCodecJoinTests.swift`

**Interfaces:**
- Produces:
  - `CELRuleJSONError.celFieldInMetadata(path: String)` — `path` is `"evaluate"` or `"applies.when"`.
  - `CELRuleJSONCodec.decodeCompiled(metadata: String, appliesWhen: String, evaluate: String) -> Result<CompiledCELRuleDocument, CELRuleJSONError>`
  - `CELRuleJSONCodec.encodeMetadata(_ definition: CELRuleDefinition) -> Result<String, CELRuleJSONError>` — same encoder options as `encode`, without `evaluate` and without `applies.when`.
  - `CELRuleJSONCodec.encode(_:)` and `decodeCompiled(_:)` keep their signatures.

- [ ] **Step 1: Write the failing tests** in `Tests/CELRuleJSONCodecJoinTests.swift`, `@Suite("CEL rule JSON codec join")`:
  - `joinDecodesMetadataAndCEL`: metadata = the `specExample` from `CELRuleJSONCodecTests` without `evaluate` and `applies.when`; `appliesWhen: "access == WRITE"`, `evaluate: "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY"`. `#expect` the definition equals `CELRuleJSONCodec.decode(specExample)`.
  - `whitespaceOnlyAppliesWhenMeansNoCondition`: `appliesWhen: "  \n\t"` → `definition.appliesCondition == nil`.
  - `multiLineCELIsKeptExactly`: `evaluate: "process.signature in ['apple:com.apple.installer']\n  ? ALLOW\n  : DENY"` → `definition.evaluation` equals that literal.
  - `evaluateInMetadataFails`: metadata with `"evaluate": "ALLOW"` → `.failure(.celFieldInMetadata(path: "evaluate"))`.
  - `appliesWhenInMetadataFails`: metadata with `"applies": {"path": "/etc", "when": "true"}` → `.failure(.celFieldInMetadata(path: "applies.when"))`.
  - `joinedSizeOverLimitFails`: three texts whose UTF-8 sizes sum to 65,537 → `.failure(.invalidValue(path: "$", reason: "the document is larger than 65536 bytes"))`.
  - `celErrorKeepsCELLocation`: `evaluate: "ALLOW &&\n"` → `.failure(.celError(field: "evaluate", …))` whose location equals the location that `CELCompiler.compile("ALLOW &&\n", expecting: .decision)` reports.
  - `parityWithFullDocument`: parameterised over these full documents: the spec example; an unknown key; a duplicate `title`; `"mitre": ["X1"]`; `"id": "nope"`; a missing `title`; `evaluate` with a CEL syntax error; `applies.when` with a CEL type error (`"when": "1"`). For each, split the document with a private test helper (parse with `JSONSerialization`, take out `evaluate` and `applies.when`, re-serialise the rest) and `#expect` the join result equals the full-document result. Compare with a private `Equatable` projection: definition on success, error on failure.
  - `metadataEncodingHasNoCELKeys`: `encodeMetadata` of the spec definition equals this literal:
    ```
    {
      "applies" : {
        "path" : "/etc/pam.d"
      },
      "authorizationSessionSeconds" : 300,
      "description" : "Only Apple installers may change /etc/pam.d.",
      "id" : "B0267342-C6B1-4348-8412-C188DF765752",
      "mitre" : [
        "T1556.003"
      ],
      "title" : "Protect PAM configuration"
    }
    ```
    (Copy the exact spacing from the current `encode` output in `CELRuleJSONCodecTests` if it differs.)
  - In `CELRuleJSONErrorTextTests`: `.celFieldInMetadata(path: "evaluate")` gives `"evaluate: write this in the CEL editor, not in the JSON."`.

- [ ] **Step 2: Run the suite and confirm each test fails** with "has no member" compile errors.

- [ ] **Step 3: Implement.** Refactor `decodeCompiled(_:)` into shared private steps: `checkSize`, `parse`, `checkDuplicates`, `requireObject`, `checkUnknownKeys`, `buildDefinition`, `compileChecked`. The join entry runs: size check on the sum of the three UTF-8 counts → `parse(metadata)` → `checkDuplicates` → `requireObject` → new `rejectCELFields` (top-level `evaluate`, then `applies.when`) → `checkUnknownKeys` → insert `evaluate` and, when `appliesWhen` is not whitespace-only, `applies.when` into the object → `buildDefinition` → `compileChecked`. `encodeMetadata` uses a private `MetadataDocument: Encodable` with `Applies { path }`.

- [ ] **Step 4: Run the suite and `CELRuleJSONCodecTests`.** Expected: all pass.

- [ ] **Step 5: Commit** `feat(app): add a CEL rule JSON join entry and metadata encoding`.

---

### Task 2: Editor document — split, template and move CEL fields

**Files:**
- Create: `clearancekit/Configure/CELRules/CELRuleEditorDocument.swift`
- Modify: `clearancekit/Configure/CELRules/CELRuleTemplate.swift`
- Modify: `Tests/CELRuleTemplateTests.swift`
- Test: `Tests/CELRuleEditorDocumentTests.swift`

**Interfaces:**
- Consumes: Task 1 `encodeMetadata`, `decodeCompiled(metadata:appliesWhen:evaluate:)`.
- Produces:
  - `enum CELRuleEditorArea: Hashable { case metadata, appliesWhen, evaluate }`
  - `struct CELRuleEditorDocument: Hashable { var metadataText: String; var appliesWhenText: String; var evaluateText: String }`
  - `static func CELRuleEditorDocument.split(_ definition: CELRuleDefinition) -> Result<CELRuleEditorDocument, CELRuleJSONError>` — `appliesWhenText` is `""` when `appliesCondition` is `nil`.
  - `func text(of area: CELRuleEditorArea) -> String` and `mutating func replace(_ area: CELRuleEditorArea, with text: String)`
  - `func movingCELFieldsOutOfMetadata() -> CELRuleEditorDocument?` — `nil` when the metadata is not a JSON object, holds no CEL key, or a present CEL key is not a string.
  - `CELRuleTemplate.newRuleDefinition(id: UUID) -> CELRuleDefinition` replaces `newRuleJSON(id:)`. Same field values as the current template: title `"New rule"`, description `""`, mitre `[]`, path `"/Users/*/Documents/Protected"`, when `"access == WRITE"`, evaluate `"process.signature in ['apple:com.apple.finder'] ? ALLOW : DENY"`, 300 seconds.

- [ ] **Step 1: Write the failing tests**, `@Suite("CEL rule editor document")`:
  - `splitThenJoinGivesSameDefinition`: for the template definition and for a definition with `appliesCondition: nil` → `decodeCompiled(metadata:appliesWhen:evaluate:)` of the split gives the same definition.
  - `splitWithoutConditionHasEmptyAppliesWhen`: `appliesWhenText == ""`.
  - `moveFillsBothEditors`: metadata = a full rule with `evaluate: "DENY"` and `applies.when: "true"` → `evaluateText == "DENY"`, `appliesWhenText == "true"`, metadata has neither key and equals the `encodeMetadata` form of that rule.
  - `moveWithOnlyEvaluateEmptiesAppliesWhen`: start with `appliesWhenText: "access == WRITE"`; metadata has `evaluate` and no `applies.when` → `appliesWhenText == ""`.
  - `moveWithOnlyAppliesWhenKeepsEvaluate`: metadata has `applies.when` only → `evaluateText` unchanged.
  - `moveRefusesNonStringEvaluate`: metadata has `"evaluate": 1` → `nil`; and `decodeCompiled(metadata:…)` gives `.wrongType(path: "evaluate", expected: .string)` — **Review Focus 5**. (If the codec reports `.celFieldInMetadata` first, change `rejectCELFields` in Task 1 to report it only for string values, and let `checkUnknownKeys` / type checks report the rest.)
  - `moveRefusesNonObject`: metadata `"[]"` → `nil`.
  - Update `CELRuleTemplateTests` to use `newRuleDefinition(id:)`: the definition compiles with `CELRuleDefinitionCompiler.compile(_, source: .user)`.

- [ ] **Step 2: Run and confirm the failures.**

- [ ] **Step 3: Implement** in `CELRuleEditorDocument.swift`. The move parses the metadata with `JSONSerialization`, removes the keys, and re-serialises the rest with `[.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]`. If the re-serialised text differs from `encodeMetadata` spacing, decode the rest through the codec's metadata path and use `encodeMetadata` instead, so one encoder writes the metadata form (AR-15).

- [ ] **Step 4: Run the suites.** Expected: pass.

- [ ] **Step 5: Commit** `feat(app): split a CEL rule into metadata JSON and CEL texts`.

---

### Task 3: Error locations and text positions

**Files:**
- Create: `clearancekit/Configure/CELRules/CELRuleEditorErrorLocation.swift`
- Create: `clearancekit/Configure/CELRules/TextPositionMapping.swift`
- Test: `Tests/CELRuleEditorErrorLocationTests.swift`, `Tests/TextPositionMappingTests.swift`

**Interfaces:**
- Produces:
  - `enum CELRuleEditorErrorLocation: Equatable { case metadata(line: Int, column: Int); case appliesWhen(CELSourceLocation?); case evaluate(CELSourceLocation?); case field(path: String) }`
  - `static func CELRuleEditorErrorLocation.of(_ error: CELRuleJSONError) -> CELRuleEditorErrorLocation`
  - `var CELRuleEditorErrorLocation.area: CELRuleEditorArea?` — `nil` only for `.field` paths that belong to no area; `.field` paths and `.celFieldInMetadata` belong to `.metadata`.
  - `enum TextPositionMapping` with `static func utf16Range(ofScalarOffset offset: Int, in text: String) -> NSRange` (one scalar's UTF-16 length; at the end of text, length 0) and `static func utf16Range(line: Int, characterColumn: Int, in text: String) -> NSRange` (one `Character`; a line counts `"\r\n"` as one `Character`, matching `CELRuleJSONCodec.lineAndColumn`), and `static func utf16Offset(ofScalarOffset offset: Int, in text: String) -> Int`.

- [ ] **Step 1: Write the failing tests:**
  - Each `CELRuleJSONError` case maps: `.syntax(line: 3, column: 7, …)` → `.metadata(line: 3, column: 7)`; `.unknownKey(path: "x")` → `.field(path: "x")`; `.celError(field: "applies.when", e)` → `.appliesWhen(location of e)`; `.celError(field: "evaluate", .costLimitExceeded(…))` → `.evaluate(nil)`; `.celFieldInMetadata(path: "evaluate")` → `.field(path: "evaluate")`.
  - Positions — **Review Focus 1 and 2**: `utf16Range(ofScalarOffset: 2, in: "a😀b")` → `NSRange(location: 3, length: 1)`; `utf16Range(ofScalarOffset: 1, in: "a😀b")` → `NSRange(location: 1, length: 2)`; a combining mark `"e\u{301}x"` scalar offset 2 → `NSRange(location: 2, length: 1)`; `utf16Range(line: 2, characterColumn: 1, in: "{\r\n}")` → `NSRange(location: 3, length: 1)`; CRLF in CEL: `CELLexer.tokens(of: "true\r\n&&")` location of `&&` passed through `utf16Range(ofScalarOffset:)` → `NSRange(location: 6, length: 1)`.

- [ ] **Step 2: Run and confirm the failures.**
- [ ] **Step 3: Implement** both files. One pass over `text.unicodeScalars` (or `text`) that sums `utf16.count`; no quadratic index walk.
- [ ] **Step 4: Run.** Expected: pass.
- [ ] **Step 5: Commit** `feat(app): map CEL rule errors to an editor area and a text range`.

---

### Task 4: Editor state — three texts, live check, cost, copy, save

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONEditorState.swift`
- Modify: `Tests/CELRuleJSONEditorStateTests.swift` (rewrite the state tests; keep the `CELRuleJSONErrorTextTests` suite)

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `struct CELRuleEditorCheck: Equatable { let definition: CELRuleDefinition; let cacheabilityHint: CELCacheabilityHint; let appliesWhenCost: CELCost?; let evaluateCost: CELCost }`
  - `struct CELRuleEditorCheckFailure: Equatable { let location: CELRuleEditorErrorLocation; let message: String; let canMoveCELFields: Bool }`
  - `enum CELRuleJSONCheckState: Equatable { case notChecked, passed(CELRuleEditorCheck), failed(CELRuleEditorCheckFailure) }`
  - `CELRuleEditorSession { let id = UUID(); let target: CELRuleEditTarget; let document: CELRuleEditorDocument }` (replaces `initialText`).
  - `CELRuleJSONEditorState(document: CELRuleEditorDocument, target: CELRuleEditTarget)` with `private(set) var document`, `private(set) var checkState`, `mutating func replace(_ area: CELRuleEditorArea, with text: String)`, `mutating func check()`, `mutating func checkForSave() -> CELRuleDefinition?`, `mutating func moveCELFieldsOutOfMetadata()`, `var definitionToSave: CELRuleDefinition?`, `var copyableJSON: String?`.
  - `static let CELRuleJSONEditorState.liveCheckDelay: Duration = .milliseconds(300)`
  - Remove `cacheabilityHint` as a separate property; it lives in `CELRuleEditorCheck`.

- [ ] **Step 1: Write the failing tests** (port each existing state test to the new API, then add):
  - `passedCheckHasCosts`: evaluate `"ALLOW"`, no condition → `evaluateCost == CELCost(fixed: 1, perAncestor: 0)`, `appliesWhenCost == nil`. Evaluate `"process.ancestors.exists(a, a.team_id == 'X') ? ALLOW : DENY"` → `evaluateCost.perAncestor > 0`; replace the `> 0` with the literal value after the first run shows it, and confirm the literal against `CELCostModel` by hand (AR-44).
  - `editClearsCheck`: `replace(.evaluate, with: …)` after a pass → `.notChecked`.
  - `sameTextKeepsCheck`: replacing with the same text keeps `.passed`.
  - `checkForSaveUsesCurrentTexts` — **Review Focus 4**: pass a check, then `replace(.evaluate, with: "DENY &&")`, then `checkForSave()` → `nil` and `checkState` is `.failed` with location `.evaluate(…)`.
  - `checkForSaveWithoutLiveCheck`: new state, no `check()`, `checkForSave()` → the definition.
  - `changedIDFails`: existing message text unchanged; location `.field(path: "id")`.
  - `celFieldInMetadataOffersMove`: failure has `canMoveCELFields == true`; after `moveCELFieldsOutOfMetadata()` the state is `.notChecked` and the document is the moved document.
  - `copyableJSONRoundTrips`: after a pass, `CELRuleJSONCodec.decode(copyableJSON!)` equals the definition; before a pass, `copyableJSON == nil`.

- [ ] **Step 2: Run and confirm the failures.**
- [ ] **Step 3: Implement.** Costs come from `CompiledCELRuleDocument.rule.appliesCondition?.cost` and `.rule.evaluation.cost`. `message` keeps `CELRuleJSONErrorText.message(for:)` text; for a `.celError`, drop the leading `"<field>, "` / `"<field>: "` because the area names the field.
- [ ] **Step 4: Run.** Expected: pass.
- [ ] **Step 5: Commit** `feat(app): give the CEL rule editor three texts, costs and a save-time check`.

---

### Task 5: Highlight scan and classification

**Files:**
- Modify: `Shared/CEL/CELLexer.swift`
- Create: `clearancekit/Configure/CELRules/CELHighlightClassifier.swift`
- Test: `Tests/CELLexerHighlightTests.swift`, `Tests/CELHighlightClassifierTests.swift`

**Interfaces:**
- Produces:
  - `struct CELHighlightToken: Equatable, Sendable { let kind: CELTokenKind; let startOffset: Int; let endOffset: Int }` (Unicode-scalar offsets, end exclusive; no `.end` token).
  - `struct CELHighlightScan: Equatable, Sendable { let tokens: [CELHighlightToken]; let errorLocation: CELSourceLocation? }`
  - `static func CELLexer.highlightTokens(of source: String) -> CELHighlightScan` — shares `CELScanner`. Over `maximumSourceLength`: no tokens, error location offset 0, line 1, column 1.
  - `enum CELHighlightClass: Equatable { case variable, constant, field, function, keyword, string, number, operatorSymbol, identifier }`
  - `struct CELHighlightSpan: Equatable { let range: NSRange; let highlightClass: CELHighlightClass }` (UTF-16 range)
  - `enum CELHighlightClassifier { static func spans(of source: String) -> [CELHighlightSpan] }`

- [ ] **Step 1: Write the failing tests:**
  - Lexer: `"a == 'x'"` → three tokens with offsets `(0,1)`, `(2,4)`, `(5,8)`, `errorLocation == nil`. `"a # b"` → one token `(0,1)` and `errorLocation?.offset == 2`. `tokens(of:)` results are unchanged for the existing lexer tests (run `CELLexerTests`).
  - Classifier, one literal sample `"process.signing_id.startsWith('x😀') && access == WRITE ? ALLOW : DENY"` → exact span list: `process` variable, `.` operatorSymbol, `signing_id` field, `startsWith` function, `(` operatorSymbol, `'x😀'` string with UTF-16 length 5 — **Review Focus 2** — and so on to the end. Write the whole list as literals.
  - `true`/`false`/`null`/`in` → keyword; `42` → number; an unknown name → identifier.
  - The variable and constant names come from the source: iterate `CELEnvironment.faaRule.variables.keys` and `.constants.keys` and `#expect` each classifies as `.variable` / `.constant` (AR-48).
  - Text after a lexical error has no span.
- [ ] **Step 2: Run and confirm the failures.**
- [ ] **Step 3: Implement.** In `CELScanner`, add `mutating func scanForHighlight() -> CELHighlightScan` that records `index` before and after each `scanToken`. Classifier rules, in this order: next token `.leftParen` → function; previous token `.dot` → field; name in `variables` → variable; name in `constants` → constant; else identifier. Convert offsets with `TextPositionMapping` in one pass.
- [ ] **Step 4: Run.** Expected: pass. Confirm the new `Shared/` change builds for the `opfilter` scheme too: `xcodebuild build -scheme opfilter -destination 'platform=macOS'` (AR-50, AR-55: list `CELLexer` consumers with `grep -rn "CELLexer" clearancekit opfilter Shared Tests` in the commit body).
- [ ] **Step 5: Commit** `feat(cel): add a highlight scan and classify CEL tokens for the editor`.

---

### Task 6: MITRE ATT&CK technique catalog

**Files:**
- Create: `scripts/generate-mitre-technique-catalog.py`
- Create: `clearancekit/Configure/CELRules/MITRETechniqueCatalogData.swift` (generated)
- Create: `clearancekit/Configure/CELRules/MITRETechniqueCatalog.swift`
- Test: `Tests/MITRETechniqueCatalogTests.swift`

**Interfaces:**
- Produces:
  - `enum MITRETechniqueStatus: Equatable { case active, deprecated, revoked }`
  - `struct MITRETechnique: Equatable { let identifier: String; let name: String; let status: MITRETechniqueStatus }`
  - `enum MITRETechniqueCatalog { static let attackVersion: String; static func technique(for id: MITRETechniqueID) -> MITRETechnique? }` (lookup through a dictionary built once from the generated array)
  - `enum MITRETechniqueWarning: Equatable { case unknown, deprecated, revoked }`
  - `struct MITRETechniqueLine: Equatable { let identifier: String; let name: String?; let warning: MITRETechniqueWarning? }` and `static func MITRETechniqueLine.lines(for ids: [MITRETechniqueID]) -> [MITRETechniqueLine]`
  - `static func MITRETechniqueLine.label(for id: MITRETechniqueID) -> String` — `"T1005 Data from Local System"`, or the bare ID when unknown.

- [ ] **Step 1: Write the generator script.** Pin the newest `enterprise-attack/enterprise-attack-<version>.json` in `github.com/mitre-attack/attack-stix-data` by a raw URL at a 40-hex commit SHA, plus its SHA-256 (AR-52). The script downloads into a new temporary directory, checks the SHA-256 (exit non-zero on mismatch), reads `attack-pattern` objects, takes `external_id` from the `mitre-attack` external reference, sets status from `revoked` then `x_mitre_deprecated`, fails on a duplicate ID, sorts by ID and writes the Swift file. The Swift file header states the ATT&CK version, "Generated by scripts/generate-mitre-technique-catalog.py. Do not edit.", and the MITRE notice: "© <year> The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation." Write each entry as `MITRETechnique(identifier: "T1005", name: "Data from Local System", status: .active),` in a `[MITRETechnique]` with an explicit type, so the type checker does not infer the literal.
- [ ] **Step 2: Run** `python3 -I scripts/generate-mitre-technique-catalog.py clearancekit/Configure/CELRules/MITRETechniqueCatalogData.swift`. Expected: exit 0 and a file with some hundreds of entries.
- [ ] **Step 3: Write the failing tests** with literals from the generated file: `T1005` → `"Data from Local System"`, `.active`; `T1556.003` → `"Pluggable Authentication Modules"`, `.active`; one revoked ID that the generated file lists as `.revoked`; `T9999` → `nil`. `lines(for:)` gives `.unknown` for `T9999` and `.revoked` for the revoked ID. `label(for:)` gives `"T1005 Data from Local System"` and `"T9999"`.
- [ ] **Step 4: Implement** `MITRETechniqueCatalog.swift`, run the tests. Expected: pass. Measure the clean build time of the data file; record it in the commit body.
- [ ] **Step 5: Commit** `feat(app): add MITRE ATT&CK technique names from a pinned STIX release`.

---

### Task 7: Code editor view with line numbers

**Files:**
- Create: `clearancekit/Configure/CELRules/CELCodeEditor.swift` (the `NSViewRepresentable`)
- Create: `clearancekit/Configure/CELRules/LineNumberRulerView.swift` (`NSRulerView` subclass)
- Modify: `clearancekit.xcodeproj/project.xcproj` (add both to the `clearancekitTests` exclusions)

**Interfaces:**
- Consumes: Task 5 `CELHighlightClassifier.spans(of:)`, Task 3 ranges.
- Produces:
  - `enum CELCodeEditorHighlighting { case cel, none }`
  - `struct CELCodeEditorErrorMark: Equatable { let range: NSRange; let line: Int }`
  - `struct CELCodeEditor: NSViewRepresentable { @Binding var text: String; let highlighting: CELCodeEditorHighlighting; let errorMark: CELCodeEditorErrorMark? }`

- [ ] **Step 1: Implement `CELCodeEditor`.** Move the `NSTextView` setup from `PlainTextEditor` (every substitution off, monospaced font, undo, no rich text). Attach `LineNumberRulerView` as the vertical ruler. On each `textDidChange`, re-apply highlight colours in `textStorage` inside `beginEditing()`/`endEditing()` for `.cel`. Draw the error mark as a red underline (`.underlineStyle`, `.underlineColor: NSColor.systemRed`) on `errorMark.range`, clamped to the text length. Use system semantic colours for the classes.
- [ ] **Step 2: Implement `LineNumberRulerView`.** Draw numbers only for the line fragments in the visible rect (`layoutManager.glyphRange(forBoundingRect:in:)`). Draw the `errorMark.line` number in `NSColor.systemRed`. Redraw on text change and on scroll (`NSView.boundsDidChangeNotification` on the clip view).
- [ ] **Step 3: Build** `xcodebuild build -scheme clearancekit -destination 'platform=macOS'`. Expected: `** BUILD SUCCEEDED **`.
- [ ] **Step 4: Commit** `feat(app): add a CEL code editor with highlighting and line numbers`.

---

### Task 8: Editor screen and rule list

**Files:**
- Modify: `clearancekit/Configure/CELRules/CELRuleJSONEditorView.swift` (new layout; remove `PlainTextEditor`)
- Modify: `clearancekit/Configure/CELRules/CELRulesView.swift` (sessions from documents; MITRE labels in the row)

**Interfaces:**
- Consumes: Tasks 2, 4, 6, 7.

- [ ] **Step 1: Wire the sessions.** "New Rule" opens `CELRuleEditorDocument.split(CELRuleTemplate.newRuleDefinition(id: UUID()))`. `beginEditing` opens `split(definition)`; on `.failure`, keep the existing `encodeFailureMessage` alert. The row shows `definition.mitreTechniqueIDs.map(MITRETechniqueLine.label(for:)).joined(separator: ", ")`.
- [ ] **Step 2: Build the layout.** From top to bottom: title; "Rule JSON" `CELCodeEditor(.none)` with the MITRE lines under it (from the passed check, with warning icons); "Applies when (CEL, optional)" `CELCodeEditor(.cel)` with its cost line; "Evaluate (CEL)" `CELCodeEditor(.cel)` with its cost line; the failure message under the area that `location.area` names, with a "Move to CEL editors" button when `canMoveCELFields`; the cacheability note (keep the existing copy); buttons Cancel, Copy JSON (`NSPasteboard.general`, disabled when `copyableJSON == nil`), Save. Cost copy: `"Cost: \(fixed) of 10,000"` and, when `perAncestor > 0`, `"plus \(perAncestor) of 1,000 for each ancestor"` — format the limit values from `CELCostLimit.faaRule`. Make the sheet resizable with a minimum of 900 × 760.
- [ ] **Step 3: Add the live check.** `.task(id: editorState.document) { … }` sleeps `CELRuleJSONEditorState.liveCheckDelay`, then calls `check()` unless cancelled. Cancellation is the designed outcome of a new key press; write that on the `try?` line (AR-29). Save calls `checkForSave()` and passes the result to the existing allow-risk gate.
- [ ] **Step 4: Build and run the full test suite.** Expected: `** TEST SUCCEEDED **`, and the new suites (`CEL rule JSON codec join`, `CEL rule editor document`, error location, text position, highlight, MITRE catalog) appear in the output (AR-50).
- [ ] **Step 5: Manual checks in the running app** (record each result for the PR body):
  - Typing in each CEL editor shows highlighting; smart quotes stay off.
  - An error in each area shows under that area, with the underline and a red line number.
  - Paste a full rule into the JSON area → "Move to CEL editors" works.
  - Copy JSON gives text that pastes back through Move to CEL editors.
  - Light and dark mode; line numbers stay correct on scroll.
  - Typing speed: paste a 64 KiB CEL text in a Release build, profile with Instruments Time Profiler, and record the per-key-press time. The target is ≤ 16 ms. If the target is missed, stop and report the number before you change to incremental lexing.
- [ ] **Step 6: Commit** `feat(app): show the CEL rule editor with live check, costs and MITRE names`.

---

### Task 9: Done check

- [ ] **Step 1:** Build all schemes (`clearancekit`, `opfilter`) and run the full test suite. Expected: both builds succeed and tests pass.
- [ ] **Step 2:** Check the diff against AR-01, AR-08, AR-15, AR-29, AR-44, AR-48, AR-50, AR-51, AR-52 and AR-55. Fix each break.
- [ ] **Step 3:** Set the design status to "Built" in `docs/superpowers/specs/2026-12-09-cel-rule-editor-design.md` and record any changes from the design there.
- [ ] **Step 4: Commit** `docs: record the CEL rule editor as built`.
