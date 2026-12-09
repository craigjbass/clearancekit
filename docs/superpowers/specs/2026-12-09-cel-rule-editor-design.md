# CEL Rule Editor — Design

**Status:** Built
**Date:** 2026-12-09
**Issue:** #206 (depends on #203 and #204; tracking: #208)

## Intent

#203 added a minimal JSON screen (`CELRuleJSONEditorView`): one plain text area that holds the whole rule, a manual Check button, and Save behind the allow-risk gate and Touch ID. CEL inside a JSON string is hard to read and hard to edit: a multi-line expression becomes one line with `\n` escapes.

This work replaces that screen with the full rule editor:

- The owner edits the CEL of `applies.when` and `evaluate` in separate editors with syntax highlighting and line numbers.
- The app joins the parts into the one JSON rule document. The stored and exported form stays the #203 JSON, with CEL as JSON strings.
- Errors show with a line and column while the owner types.
- The editor shows the cacheability note, the static cost, and the MITRE ATT&CK technique names.

## Goals

- A rule editor with three text areas: the metadata JSON, the `applies.when` CEL, and the `evaluate` CEL.
- Syntax highlighting and line numbers in the two CEL editors. Line numbers in the metadata JSON editor.
- A check that runs while the owner types, with the error position marked in the correct text area.
- The #204 cacheability note, and the static CEL cost of each expression against its limit.
- The name of each MITRE ATT&CK technique ID in the rule.

## Non-goals

- Tests of a rule against events. #211 adds test cases inside the rule JSON (see `2026-12-09-cel-rule-tests-design.md`). This work does not change opfilter, `FolderOpenEvent` or any XPC type.
- A measured timing figure. The #204 design ruled it out: no measurement of the user's own rule exists.
- YAML input.
- Editing of MDM rules or translated `FAARule`s. They stay read only.
- A change to the JSON rule format or to `CELRuleJSONCodec` field names.

## Anti-goals

- A rule that the editor accepts and opfilter then rejects. Save still runs the full `CELRuleJSONCodec` decode and compile on the joined document.
- Save of a rule whose last check does not belong to the current text of all three areas.
- A highlighter or line-number ruler that makes typing slow on a 64 KiB document (`maximumDocumentBytes`).
- A new Swift package or other dependency for the editor (AR-51).

## Constraints

- `CELRuleJSONCodec` is the only place that decodes rule JSON. It does the strict key scan (unknown and duplicate keys), the size limit, the nesting limit and the compile.
- `CELSourceLocation.offset` counts Unicode scalars. `NSTextView` ranges count UTF-16 code units. The editor must convert.
- `CELLexer.tokens(of:)` stops at the first lexical error and returns only the error.
- `CELCompiledProgram.cost` holds the static cost of one expression. `CELCostLimit.faaRule` is the limit for each expression (10,000 fixed, 1,000 per ancestor).
- `CELCacheabilityHint(for: CELRule)` gives the #204 note.
- `Shared/` code does not import `AppKit` or `SwiftUI` (AR-01). Highlight spans are computed in pure code; only the view applies colours.
- `PlainTextEditor` turns off smart quotes and other text substitution. The new editors must keep that, because CEL uses single-quoted strings.

## Approaches considered

| Option | Trade-off |
|---|---|
| **1. Metadata JSON plus two CEL editors** | CEL is edited as plain multi-line text with highlighting. A CEL error maps straight to its editor. Pasting a full rule JSON needs one extra step. **Chosen by the owner.** |
| 2. One full JSON text area with read-only CEL previews | One source of truth, and paste works with no extra step. CEL is still edited inside JSON strings with `\n`, which is the problem in the owner's comment on #206. |
| 3. A form plus two CEL editors, with no JSON text | Easy to read, but not a JSON editor, and the #211 test cases need a JSON text area. |

## Design

### 1. Editor document

New value type `CELRuleEditorDocument` (app, `clearancekit/Configure/CELRules/`) with three texts:

- `metadataText` — a JSON object with every rule key except `evaluate` and `applies.when`: `id`, `title`, `description`, `mitre`, `applies.path`, `authorizationSessionSeconds`.
- `appliesWhenText` — the CEL source of `applies.when`. An empty or whitespace-only text means the key is absent.
- `evaluateText` — the CEL source of `evaluate`.

**Split** (when the editor opens): from a `CELRuleDefinition`, the metadata text is the `CELRuleJSONCodec` encoding without the two CEL keys (`.prettyPrinted`, `.sortedKeys`, `.withoutEscapingSlashes`, as today). The CEL texts are the definition's `appliesCondition` and `evaluation`, unchanged. The new-rule template becomes a `CELRuleDefinition` value, not a JSON string, and opens through the same split.

**Join** (for each check and for Save): a new codec entry, `CELRuleJSONCodec.decodeCompiled(metadata:appliesWhen:evaluate:)`, runs the existing pipeline on the metadata text and takes the two CEL fields from the CEL texts. The full-document entry `decodeCompiled(_:)` stays for the "Move to CEL editors" action and for #211. Both entries share one implementation, so the strict checks cannot drift. The 64 KiB limit applies to the joined document.

**Copy JSON:** the editor has a "Copy JSON" button. After a passed check, the button puts the joined one-document JSON (`CELRuleJSONCodec.encode` of the checked definition) on the pasteboard. Today the #203 screen is the only place that shows the full JSON of a user CEL rule, so without this button the owner cannot get the rule out. The button is disabled when the last check did not pass.

**CEL keys in the metadata area:** when the metadata JSON holds `evaluate` or `applies.when`, the check fails with a declared error, and the editor shows a "Move to CEL editors" button. The editor never moves text without the button, so text does not change under the owner while they type. The button treats the metadata text as one full pasted rule:

- `evaluateText` becomes the pasted `evaluate` value. When the pasted text has no `evaluate`, `evaluateText` does not change.
- `appliesWhenText` becomes the pasted `applies.when` value. When the pasted text has `evaluate` but no `applies.when`, `appliesWhenText` becomes empty, so the saved rule has no condition that the pasted rule does not have. (Builder-check ruling: the pasted document is the source of truth.)
- The button removes both keys from the metadata text and re-formats the metadata text with the codec's encoder options.
- The button is shown only when the metadata text parses as a JSON object and each CEL key that is present holds a string. Other cases show the normal error.

### 2. Errors and positions

New enum `CELRuleEditorErrorLocation` with cases for each area: `.metadata(line:column:)`, `.appliesWhen(line:column:)`, `.evaluate(line:column:)`, and `.field(path:)` for a JSON value error that has a key path but no position (for example `mitre[2]`).

- JSON syntax errors keep the existing line and column, now against the metadata text.
- CEL errors keep the `CELSourceLocation` line and column of the CEL text. A CEL error with no location (`costLimitExceeded`, `wrongResultType`, `sourceTooLong`) marks the whole editor.
- The message text stays in `CELRuleJSONErrorText`, with the field name taken off where the area already says it.

The editor shows the message under the area, and marks the position in the area: a red underline on the token at the position (or one character when no token starts there) and a red mark on that line number. A pure function maps a line and column to a UTF-16 range in the text, and tests pin it for text with emoji and combining marks.

### 3. Live check

- The editor runs the full check 300 ms after the last change in any area. A new change cancels the waiting check.
- The check runs on the main actor. It is the existing in-app decode and compile, bounded by the 64 KiB document limit and the CEL cost limit.
- The Check button is removed. Save is enabled only when the last check passed for the current three texts.
- Save runs the check once more, synchronously, on the current texts, and saves only that result. This removes any window between the last live check and Save.
- The allow-risk gate and Touch ID stay as they are.

### 4. CEL editors: highlighting and line numbers

**Tokens for highlighting.** New `CELLexer.highlightTokens(of:)` in `Shared/CEL/` returns the tokens up to the first lexical error and the error location, if any. It shares the scanner with `tokens(of:)`. Text after a lexical error shows with no highlighting.

**Classes.** A pure mapper (app) turns each token into one highlight class: variable (`path`, `access`, `operation`, `process`, `responsible`), constant (`READ`, `WRITE`, `ALLOW`, `DENY`, `REQUIRE_AUTHORIZATION`), field (an identifier after `.`), function (an identifier before `(`), keyword (`in`, `true`, `false`, `null`), string, number, operator, and other identifier. Names come from `CELEnvironment.faaRule`, not from a second list (AR-48).

**View.** One `NSViewRepresentable` code editor (AppKit) for all three areas:

- `NSTextView` with every text substitution off, monospaced font, undo, and no rich text.
- A line-number ruler (`NSRulerView` subclass) that draws only the visible lines.
- Highlighting applies colour attributes to the changed text storage on each edit. The CEL areas use the CEL highlighter. The metadata area has line numbers and no highlighting.
- Colours are system semantic colours, so light and dark mode work.

### 5. Cacheability and cost

After a passed check, a footer shows:

- The #204 cacheability note, unchanged, when `CELCacheabilityHint` is `.notCacheableForSomeProcesses`.
- Under each CEL editor: "Cost: N of 10,000", and "plus M of 1,000 for each ancestor" when the per-ancestor cost is above zero. The values come from `CELCompiledProgram.cost` and `CELCostLimit.faaRule`. Product copy is left to the builder.

### 6. MITRE ATT&CK names

- A generated Swift table, `MITRETechniqueCatalog` (app), maps each ATT&CK Enterprise technique and sub-technique ID to its name and its status: active, deprecated or revoked.
- A committed generator script in `scripts/` reads one pinned release of the MITRE `attack-stix-data` Enterprise bundle. The script checks the bundle with a pinned SHA-256 (AR-52) and writes the Swift file. The script uses only the Swift or Python standard library (AR-51). The generated file states the ATT&CK version and the MITRE ATT&CK terms-of-use notice.
- The editor shows a list under the metadata area: one line for each ID in `mitre`, with the ID and the name. An unknown ID, and a deprecated or revoked ID, shows a warning on its line. A warning does not block Save.
- The CEL rule list (`CELRulesView`) shows "T1005 Data from Local System" in place of the bare ID list.

### 7. Files

- Changed: `CELRuleJSONCodec` (new join entry), `CELRuleJSONEditorState` (three texts, error locations, cost), `CELRuleJSONEditorView` (new layout), `CELRuleTemplate` (definition value), `CELRulesView` (open the editor from a definition; MITRE names in the row), `CELLexer` (highlight tokens).
- New: `CELRuleEditorDocument`, `CELRuleEditorErrorLocation`, `CELHighlightClass` mapper, text-position mapper, `CELCodeEditor` (AppKit view and ruler), `MITRETechniqueCatalog` (generated), generator script.
- The builder may split or rename these within AR-08.

## Testing

- **Copy JSON:** the copied text decodes with `decodeCompiled(_:)` to the checked definition.
- **Move to CEL editors:** a pasted rule with both keys fills both editors; a pasted rule with only `evaluate` empties `appliesWhenText`; a non-string CEL value shows the normal error and no button.
- **Split and join:** split of a definition then join gives the same definition; empty `appliesWhenText` gives no `applies.when`; multi-line CEL round-trips through the joined JSON with `\n`.
- **Codec parity:** for every existing `CELRuleJSONCodecTests` input, the full-document entry and the join entry give the same result or the same error.
- **Metadata errors:** CEL keys in the metadata text give the declared error; the move action moves the values and removes the keys.
- **Error locations:** a JSON syntax error, a CEL error in each editor, a CEL error with no location, and a key-path error each map to the correct `CELRuleEditorErrorLocation`.
- **Position mapping:** line and column to UTF-16 range with ASCII, emoji, combining marks and CRLF.
- **Live-check state:** a text change clears the passed result; Save uses a fresh check of the current texts; a changed ID on an existing rule still fails.
- **Highlighting:** each class from a literal sample expression; text after a lexical error has no tokens; the class names come from `CELEnvironment.faaRule`.
- **Cost:** a known expression gives literal cost values (AR-44).
- **MITRE catalog:** pinned literal entries for a few IDs (one technique, one sub-technique, one revoked); an unknown ID gives no name.
- The AppKit view and ruler are checked by hand: typing speed on a 64 KiB document, light and dark mode, line numbers on scroll.

## Risks

- **Highlighting cost.** Re-lexing the whole CEL text on each key press is linear in the text. Each CEL text is at most a part of the 64 KiB document. Target (builder-check ruling): lex, highlight and ruler redraw for one key press take at most 16 ms (one frame at 60 Hz) on a 64 KiB CEL text, measured in a Release build. Start with a full re-lex and TextKit 1 (`layoutManager`). Move to incremental lexing only when the measured number misses the target. State the measured number in the PR body.
- **ATT&CK data size.** The Enterprise bundle has some hundreds of techniques and sub-techniques. The generated table adds a small amount of app binary size.

## Left to the builder

- Type and file names beyond those named here.
- Product copy for the cost footer and the MITRE warnings.
- The colours for each highlight class, within system semantic colours.
- Window size and split-view proportions.
- Whether the generator script is Swift or Python (standard library only).

## As built

The built editor differs from the design in these points.

- The 64 KiB limit applies to the joined JSON document: the UTF-8 byte count of the encoded rule (the Copy JSON text) is at most 65,536. The join also checks the metadata text alone against the limit before the JSON parse. A large CEL text does not hide the "Move to CEL editors" offer, because the move depends on the metadata text alone.
- A non-string `evaluate` or `applies.when` in the metadata text gives a wrong-type error. It does not give the "write this in the CEL editor" error. Only a string value offers "Move to CEL editors".
- "Move to CEL editors" parses the metadata text with `JSONSerialization`. When the moved rule does not compile, the new metadata text is the `JSONSerialization` output (sorted keys, pretty-printed), not the canonical encoding.
- Undo after "Move to CEL editors" gives the texts before the move back. The editor replaces its text with an undoable text change.
- A blank or whitespace-only `applies.when` editor means no condition.
- A CEL error without a location shows the message under the editor with no underline. The cases are the cost limit, a wrong result type and a source that is too long.
- The error underline covers one character at the error position (one Unicode scalar in CEL), not the whole token.
- MITRE names, the cost lines and the cacheability note come from the last passed check. While a new check waits, the editor shows them at half opacity. A failed check removes them. Save and Copy JSON use the current check only.
- MITRE names come from ATT&CK Enterprise 20.1 (attack-stix-data commit a8db2f52eb933c9c99060c123e088b3326d3a607). The catalog holds 867 techniques.
- The editor uses TextKit 1 for the line-number ruler.
- The ruler counts lines with the same rule as the error position: in the metadata editor every character that `Character.isNewline` accepts (CR LF is one line break), in the CEL editors line feeds only.
- Highlighting uses layout manager temporary attributes on the visible character range plus 1,024 characters on each side. The editor shows them again after each scroll or size change of the visible area. The editor does not highlight while an input method has marked text. CEL strings are green, so red is only for errors.
- The cost numbers use the locale of the user for digit grouping.
- Time per key press on a 64 KiB CEL text, measured with a standalone harness built with `swiftc -O` (median of 21 key presses at the end of the text): 5.2 ms for highlight spans, visible temporary attributes, visible relayout and ruler redraw (spans 3.6 ms, attributes 0.5 ms, ruler 1.1 ms; maximum 7.1 ms). The earlier full-text attribute pass measured 36.2 ms with the same text (15.2 ms spans and attributes, 21.0 ms visible relayout). A scroll step measures 0.6 ms.
- Not measured yet: the Release time per key press in the app with Instruments, and the GUI checks. The owner runs them.
