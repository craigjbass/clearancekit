# CEL Rule Model, JSON Rule Format and CEL Enforcement Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make CEL the engine that decides every file-access event, add a CEL rule model that the owner writes as JSON in the app, store user CEL rules in a signed table, read MDM CEL rules, and keep a flag that switches the decision back to `checkFAAPolicy`.

**Architecture:** `CELRuleDefinition` (Shared, `Codable`, no JSON format code) is the stored and transport form. The app parses the user-facing JSON with `CELRuleJSONCodec` and sends the typed definition over XPC. opfilter builds one `CELDecidingPolicy` per policy change from built-in, MDM and user `FAARule`s (translated) plus MDM and user CEL rules, off the AUTH path. `FileAuthPipeline` reads an `EnforcedPolicy` that is either `.currentEngine([FAARule])` or `.cel(CELDecidingPolicy)`, and maps each `CELPolicyDecision` to the existing `PolicyDecision`, so the audit log, TTY notices and Touch ID do not change.

**Tech Stack:** Swift, Foundation (`JSONSerialization`, `JSONEncoder`, `JSONDecoder` in the app only), SQLite, NSXPC, SwiftUI, Swift Testing. No third-party dependency.

**Spec:** `docs/superpowers/specs/2026-12-07-cel-rule-model-design.md`. Issue #203 (absorbs #205; tracking #208). Read the "As built" notes in `docs/superpowers/plans/2026-12-06-cel-engine.md` before you start.

## Global Constraints

- ADR-O09: no third-party dependency. `JSONDecoder`, `JSONEncoder` and `JSONSerialization` are allowed.
- JSON rule format code lives in `clearancekit/` only. `Shared/` compiles into opfilter, so no JSON rule code goes there. A `Codable` conformance in `Shared/` is allowed.
- `Shared/CEL/` is pure Swift: no I/O, no `EndpointSecurity`, `AppKit`, `SwiftUI`, `SQLite`, `os`.
- No `fatalError`, `precondition`, force-unwrap or unchecked arithmetic on any path that rule source, JSON text, plist values or database rows reach. Errors are typed values.
- IR and syntax walks are iterative (explicit stack), not recursive. The type checker and the interpreter already work this way.
- Fail closed: a rule that fails to compile in opfilter denies every access on its `appliesPath`. `CELPolicyDecision.failed` maps to a deny.
- `user_rules` does not change. Existing signatures must still verify.
- No migration writes to a signed table. Migration 016 only creates `user_cel_rules`. No migration seeds `cel_engine_decides`.
- Flag `cel_engine_decides`: missing row reads **true**. Suspect `feature_flags` table gives **true**.
- ADR-A11: the app sends every new selector only when `ServiceBuildCompatibility` is `.sameBuild`. opfilter sends a new client selector only to a client that subscribed.
- Rule UUIDs: the app creates a user rule UUID with `UUID()`. Code UUIDs (the flag ID) come from `uuidgen`. Never write a UUID by hand.
- Rule order at equal specificity: rules with an applies condition first (as `checkFAAPolicy` puts `enforceOnWriteOnly` rules first), then built-in `FAARule`s → MDM `FAARule`s → MDM CEL rules → user `FAARule`s (including presets) → user CEL rules.
- `ruleName` of a CEL decision is the rule's `appliesPath`. `matchedCriterion` is `"CEL: <title>"`.
- New CEL rules use `DoubleStarParentMatching.allNestedDirectories`. Translated `FAARule`s keep their stored value.
- Tests: Swift Testing (`@Suite`, `@Test`, `#expect`). Fakes are `Fake…`, private, nested in the test file. TDD: one failing assertion at a time. No `@testable import clearancekit` in `Tests/`. Every test that starts a `FileAuthPipeline` calls `stop()` at the end.
- Test command: `xcodebuild test -scheme clearancekitTests -destination 'platform=macOS' -only-testing:clearancekitTests/<SuiteType>`.
- Folder membership: `Shared/` compiles into the app, opfilter and tests; `opfilter/` into opfilter and tests; `clearancekit/` into the app and tests. Every new SwiftUI view file must be added to the `clearancekitTests` exclusions in `clearancekit.xcodeproj/project.xcproj`, next to `Monitor/CELShadow/CELShadowView.swift`.
- Code style: CLAUDE.md "Swift Conventions". Enums over booleans. Guard clauses. No `else` after `return`. UI copy is product copy.

## Review Focus

1. **An `appliesPath` that is empty, relative, `/` or contains `//`**, from MDM, a tampered row or a locked-down suspect row. A deny-all rule on `""` matches every path (`pathIsProtected` trims to an empty prefix). Expected: the rule is left out of the policy and listed as a compile failure that is not enforced. As built, the MDM parser keeps such a rule so that the policy builder lists it. Tests in Task 8 and Task 11.
2. **JSON values with the wrong JSON type or a hidden duplicate**: `"authorizationSessionSeconds": true`, `"title": 1`, `"mitre": "T1556"`, a duplicate key inside `applies`, and `"title"` next to `"title"`. Expected: `wrongType` or `duplicateKey` with the exact path. Test in Task 4.
3. **Integer literals at the edge**: `-9223372036854775808`, `- -9223372036854775808`, `-(9223372036854775808)`. Expected: the first is valid; the others give `integerOverflow`, with no trap. Test in Task 1.
4. **`REQUIRE_AUTHORIZATION` from the null-responsible branch** (`responsible == null ? REQUIRE_AUTHORIZATION : DENY`). Expected: a deny with checked process `.unknownResponsible`. Touch ID is not offered to the process itself. Test in Task 11.
5. **A policy change or a flag change between hot-path classification and the slow-path decision.** Expected: the slow path decides with the `EnforcedPolicy` that the hot path captured. Test in Task 12.

---

### Task 1: #201 must-fix items in the CEL engine

**Files:**
- Modify: `Shared/CEL/CELError.swift`, `Shared/CEL/CELTypeChecker.swift`, `Shared/CEL/CELTreeInterpreter.swift`, `Shared/CEL/CELToken.swift`, `Shared/CEL/CELLexer.swift`, `Shared/CEL/CELParser.swift`
- Test: `Tests/CELTypeCheckerTests.swift`, `Tests/CELTreeInterpreterTests.swift`, `Tests/CELLexerTests.swift`, `Tests/CELParserTests.swift`, `Tests/CELConformanceTests.swift`

**Interfaces:**
- Produces:
  - `CELError.internalInvariant(String)`
  - `struct CELLoweredValueStack` (internal, in `CELTypeChecker.swift`): `mutating func push(_ node: CELLoweredNode)`, `mutating func pop() throws(CELError) -> CELLoweredNode`, `func topType() throws(CELError) -> CELType`, `func belowTopType() throws(CELError) -> CELType`. `CELLoweredNode` and `CELActiveLoop` become internal.
  - `struct CELActiveLoopStack`: `mutating func push(_ loop: CELActiveLoop)`, `mutating func pop() throws(CELError) -> CELActiveLoop`
  - `CELTokenKind.intLiteral(magnitude: UInt64)` replaces `intLiteral(Int64)`. The lexer accepts magnitudes up to `9_223_372_036_854_775_808`.
  - Invariant messages as named constants: `"type checker value stack is empty"`, `"type checker value stack has fewer than two values"`, `"type checker has no active loop"`, `"negative loop slot count <n>"`.

- [ ] **Step 1: Write failing tests**

```swift
// CELTypeCheckerTests
@Test("popping an empty value stack gives internalInvariant")
func emptyValueStack() {
    var stack = CELLoweredValueStack()
    #expect(throws: CELError.internalInvariant("type checker value stack is empty")) { _ = try stack.pop() }
}
@Test("belowTopType with one value gives internalInvariant")          // "type checker value stack has fewer than two values"
@Test("popping an empty loop stack gives internalInvariant")          // "type checker has no active loop"
@Test("negating Int64.min reports integerOverflow")                   // "- -9223372036854775808" → .integerOverflow(_)  (Review Focus 3)

// CELTreeInterpreterTests
@Test("a negative loop slot count gives internalInvariant")
// CELTypedExpression(root: .constant(index: 0), type: .bool, constants: CELConstantPool(values: [.bool(true)], stringSets: []), loopSlotCount: -1)
// → evaluate == .failure(.internalInvariant("negative loop slot count -1"))

// CELLexerTests — replace rejectsIntegerOverflow
@Test("reads 9223372036854775808 as a magnitude and rejects one more")
// "9223372036854775808" → [.intLiteral(magnitude: 9_223_372_036_854_775_808), .end]
// "9223372036854775809" → .failure(.integerOverflow(CELSourceLocation(offset: 0, line: 1, column: 1)))

// CELParserTests
@Test("folds minus and an integer literal into one negative literal")  // "-9223372036854775808" → .literal(.int(Int64.min), _)
@Test("rejects an unfolded magnitude above Int64.max")                 // "9223372036854775808", "-(9223372036854775808)" → .integerOverflow
```

Conformance table: change `"-9223372036854775808 < 0"` to `isTrue`. Add `"-9223372036854775808 < -9223372036854775807"` → `isTrue` and `#""é" == "é""#` → `isTrue` (Swift `String` canonical equivalence, item 3). Remove the line "Int64.min cannot be written as a literal." from the deviation comment.

- [ ] **Step 2: Run tests, expect FAIL** (`CELLoweredValueStack` not defined).
- [ ] **Step 3: Implement.** Replace every `values.removeLast()`, `values[values.count - 1]`, `values[values.count - 2]` and `activeLoops.removeLast()` in `CELTypeCheckerState` with the throwing stack calls. Negation in `scheduleUnary` and `constantItem` uses `Int64(0).subtractingReportingOverflow(_:)` and throws `.integerOverflow(location)` on overflow. `CELTreeInterpreter.evaluate` returns the invariant failure before it builds `CELTreeEvaluation` when `loopSlotCount < 0`. The parser folds `.minus` followed directly by `.intLiteral` in `parseUnary`; an unfolded magnitude above `Int64.max` is `.integerOverflow` at the literal location.
- [ ] **Step 4: Run tests, expect PASS.** Also run `CELConformanceTests`, `CELFuzzTests`, `FAARuleTranslationEquivalenceTests`.
- [ ] **Step 5: Commit** `fix(cel): return typed errors for engine invariants and allow Int64.min`

---

### Task 2: Shared path pattern validator

> **As built:** one trailing `/` is valid (`/etc/pam.d/` and the shipped preset path `/etc/ssh/` are accepted), because `pathIsProtected` accepts it. `/` alone and an empty component before the end (`/etc//pam.d`) are invalid. The test list below that rejects `/etc/pam.d/` is out of date.

**Files:**
- Create: `Shared/PathPatternValidator.swift`
- Test: `Tests/PathPatternValidatorTests.swift`

**Interfaces:**
- Produces:
  - `enum PathPatternError: Error, Equatable, Sendable { case empty, notAbsolute, emptyComponent }`
  - `enum PathPatternValidity: Equatable, Sendable { case valid; case invalid(PathPatternError) }`
  - `enum PathPatternValidator { static func validity(of pattern: String) -> PathPatternValidity }`

- [ ] **Step 1: Write failing tests**

```swift
@Suite("Path pattern validator")
struct PathPatternValidatorTests {
    @Test("accepts absolute patterns with wildcards", arguments: ["/etc/pam.d", "/Users/*/Library/**", "/tmp/a?c"])
    func acceptsValid(pattern: String) { #expect(PathPatternValidator.validity(of: pattern) == .valid) }
    @Test("rejects the empty pattern")                 // "" → .invalid(.empty)
    @Test("rejects a relative pattern")                // "etc/pam.d" → .invalid(.notAbsolute)
    @Test("rejects empty components", arguments: ["/", "/etc//pam.d"])   // → .invalid(.emptyComponent)
    @Test("accepts one trailing slash")                 // "/etc/pam.d/" → .valid
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with `pattern.split(separator: "/", omittingEmptySubsequences: false)`: the first element must be empty (absolute), every other element must be non-empty. `/` therefore gives `.emptyComponent`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add shared path pattern validator`

---

### Task 3: CEL rule model and definition compiler

> **As built:** `CELRuleCompileError` also has `case appliesConditionIssue(CELAppliesConditionIssue)` (`.deniesAllAccess`), and `CELRuleDefinition` has `appliesConditionIssue: CELAppliesConditionIssue?`, set only by the MDM parser and encoded only when present (Task 8). `CELRule` stores `readsAncestors` and `readsResponsible`, worked out once in its `init` from the analyses of the applies condition and the evaluation, so the AUTH path reads stored values.

**Files:**
- Create: `Shared/CEL/CELRuleDefinition.swift`, `Shared/CEL/CELRuleDefinitionCompiler.swift`
- Modify: `Shared/CEL/CELRule.swift`, `Shared/CEL/CELCompiler.swift`, `Shared/CEL/FAARuleTranslator.swift`, every test that builds a `CELRule` (`Tests/CELPolicyTests.swift`, `Tests/CELShadowEvaluatorTests.swift`)
- Test: `Tests/CELRuleDefinitionTests.swift`, `Tests/CELRuleDefinitionCompilerTests.swift`

**Interfaces:**
- Consumes: `PathPatternValidator` (Task 2), `CELCompiler`, `CELRule`, `RuleSource`.
- Produces:
  - `struct MITRETechniqueID: Hashable, Sendable, Codable { let identifier: String; init?(_ identifier: String) }`. Valid form: `T` + 4 digits, optional `.` + 3 digits. Codable as one string; decoding an invalid string throws `DecodingError.dataCorrupted`.
  - `struct CELRuleDefinition: Equatable, Sendable, Codable` with `id: UUID`, `title: String`, `ruleDescription: String`, `mitreTechniqueIDs: [MITRETechniqueID]`, `appliesPath: String`, `appliesCondition: String?`, `evaluation: String`, `authorizationSessionDuration: TimeInterval`; `static let defaultAuthorizationSessionDuration: TimeInterval = 300`. Its own `CodingKeys` use the Swift property names. `appliesCondition` uses `encodeIfPresent`.
  - `struct CELRuleIdentity: Equatable, Sendable { let id: UUID; let source: RuleSource; let appliesPath: String; let title: String }`
  - `CELRule` gains `let title: String` and `var identity: CELRuleIdentity`. `FAARuleTranslator.compile` sets `title` to `protectedPathPrefix`.
  - `CELCompiledProgram` gains `let stringConstants: Set<String>`: every `.string` constant, every string in a `.list` constant, and every member of every string set.
  - `enum CELRuleCompileError: Error, Equatable, Sendable { case invalidPath(PathPatternError); case appliesCondition(CELError); case evaluation(CELError) }`
  - `enum CELRuleDefinitionCompiler { static func compile(_ definition: CELRuleDefinition, source: RuleSource) -> Result<CELRule, CELRuleCompileError>; static func compileFailures(of definitions: [CELRuleDefinition], source: RuleSource) -> [CELRuleCompileFailure] }`. Check order: path, applies condition (`.bool`), evaluation (`.decision`).
  - `enum CELCompileFailureEnforcement: String, Codable, Sendable { case deniesAllAccess, notEnforced }`
  - `struct CELRuleCompileFailure: Codable, Equatable, Sendable { let ruleID: UUID; let source: RuleSource; let title: String; let appliesPath: String; let errorText: String; let enforcement: CELCompileFailureEnforcement }`. An `.invalidPath` failure is `.notEnforced`; any other failure is `.deniesAllAccess`.

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL rule definition")
struct CELRuleDefinitionTests {
    @Test("MITRE IDs accept T1556 and T1556.003", arguments: ["T1556", "T1556.003"])
    @Test("MITRE IDs reject malformed text", arguments: ["t1556", "T155", "T1556.03", "T1556.0031", "T1556.", ""])  // init? == nil
    @Test("internal Codable round trip keeps every field")            // JSONEncoder → JSONDecoder == original
    @Test("internal coding keys differ from the user-facing JSON names")
    // top-level keys == ["appliesCondition", "appliesPath", "authorizationSessionDuration", "evaluation", "id", "mitreTechniqueIDs", "ruleDescription", "title"]
    @Test("decoding an invalid MITRE ID throws")
}

@Suite("CEL rule definition compiler")
struct CELRuleDefinitionCompilerTests {
    @Test("compiles a valid definition with its source, title and allNestedDirectories")
    @Test("a relative applies path gives invalidPath")                 // .failure(.invalidPath(.notAbsolute))
    @Test("an applies condition with a decision result gives appliesCondition")  // .appliesCondition(.wrongResultType(expected: .bool, found: .decision))
    @Test("a boolean evaluation gives evaluation")                     // .evaluation(.wrongResultType(expected: .decision, found: .bool))
    @Test("string constants include set members and literals")        // "process.signature in ['A:b'] ? ALLOW : DENY" → ["A:b"]
    @Test("compile failures mark an invalid path notEnforced and a CEL error deniesAllAccess")
    @Test("translated rules carry the path pattern as title")          // FAARuleTranslator.compile(rule).get().title == rule.protectedPathPrefix
}
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `errorText` is `String(describing:)` of the `CELRuleCompileError`.
- [ ] **Step 4: Run, expect PASS.** Also run `CELPolicyTests`, `FAARuleTranslatorTests`, `CELShadowEvaluatorTests`.
- [ ] **Step 5: Commit** `feat(cel): add CEL rule definition and definition compiler`

---

### Task 4: JSON rule codec (app)

> **As built:** `encode` returns `Result<String, CELRuleJSONError>`: a definition that does not encode (for example a session length that is not finite) gives `.failure`, and Edit and View as JSON show it. `decode` rejects a document larger than 65,536 bytes, then runs an iterative nesting-depth check (limit 32) before `JSONSerialization`, which recursed and failed on deep nesting. The key scanner is linear in the input.

**Files:**
- Create: `clearancekit/Configure/CELRules/CELRuleJSONCodec.swift`, `clearancekit/Configure/CELRules/CELRuleJSONError.swift`, `clearancekit/Configure/CELRules/CELRuleJSONKeyScanner.swift`, `Tests/SplitMix64.swift` (move `SplitMix64` out of `Tests/CELFuzzTests.swift`, make it internal)
- Test: `Tests/CELRuleJSONCodecTests.swift`, `Tests/CELRuleJSONCodecFuzzTests.swift`

**Interfaces:**
- Consumes: `CELRuleDefinition`, `MITRETechniqueID`, `CELRuleDefinitionCompiler`, `CELRuleCompileError` (Task 3).
- Produces:
  - `enum CELRuleJSONType: Equatable { case object, string, array, number }`
  - `enum CELRuleJSONError: Error, Equatable { case syntax(line: Int, column: Int, message: String); case unknownKey(path: String); case duplicateKey(path: String); case missingField(path: String); case wrongType(path: String, expected: CELRuleJSONType); case invalidValue(path: String, reason: String); case celError(field: String, CELError) }`
  - `enum CELRuleJSONCodec { static func decode(_ text: String) -> Result<CELRuleDefinition, CELRuleJSONError>; static func encode(_ definition: CELRuleDefinition) -> String }`
  - Field paths: `id`, `title`, `description`, `mitre`, `mitre[<n>]`, `applies`, `applies.path`, `applies.when`, `evaluate`, `authorizationSessionSeconds`.
  - Required: `id`, `title`, `applies`, `applies.path`, `evaluate`. Optional: `description` (`""`), `mitre` (`[]`), `applies.when` (`nil`), `authorizationSessionSeconds` (`300`).

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL rule JSON codec")
struct CELRuleJSONCodecTests {
    @Test("decodes the spec example")                     // the JSON block in the spec, section "JSON format" → all fields, appliesCondition "access == WRITE"
    @Test("single-quoted CEL strings decode and compile") // evaluate "process.signature in ['apple:com.apple.installer'] ? ALLOW : DENY"
    @Test("round trip encode then decode is equal")       // with and without applies.when
    @Test("encode sorts keys, does not escape slashes and omits a missing when")
    @Test("reports syntax errors with line and column")   // "{\n  \"id\": }" → .syntax(line: 2, column: 9, message: _)
    @Test("rejects an unknown key at the top and inside applies")   // "colour" → .unknownKey(path: "colour"); "applies.glob" → .unknownKey(path: "applies.glob")
    @Test("rejects duplicate keys, including nested and escaped spellings")  // Review Focus 2
    // two "title" → .duplicateKey(path: "title"); two "path" in applies → .duplicateKey(path: "applies.path");
    // "title" and "title" → .duplicateKey(path: "title")
    @Test("reports each missing required field", arguments: ["id", "title", "applies", "applies.path", "evaluate"])  // .missingField(path:)
    @Test("reports wrong JSON types")                      // Review Focus 2
    // "authorizationSessionSeconds": true → .wrongType(path: "authorizationSessionSeconds", expected: .number)
    // "title": 1 → .wrongType(path: "title", expected: .string); "mitre": "T1556" → .wrongType(path: "mitre", expected: .array)
    @Test("rejects an invalid MITRE ID with its index")   // ["T1556", "X1"] → .invalidValue(path: "mitre[1]", reason: _)
    @Test("rejects an empty title, a bad UUID and a session length of zero or less")
    @Test("reports path errors on applies.path")           // "etc" → .invalidValue(path: "applies.path", reason: _)
    @Test("reports CEL errors with their field")           // when "access ==" → .celError(field: "applies.when", _); evaluate "true" → .celError(field: "evaluate", .wrongResultType(expected: .decision, found: .bool))
}
```

Fuzz suite: 5,000 inputs from `SplitMix64(seed: 0xC0DEC)`: random bytes, random JSON-like tokens, and mutations of the spec example (delete one character, duplicate one key, swap two tokens, replace a value with `true`, `1`, `[]`, `{}`, `null`). Expected: `decode` returns for every input. Every `.success` re-encodes and decodes to an equal definition.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement `decode`** in this order: `JSONSerialization.jsonObject` (syntax: line and column from the `NSJSONSerializationErrorIndex` user-info offset; when the key is absent, the position after the last character) → `CELRuleJSONKeyScanner` (duplicates) → unknown keys → missing fields and types (an `NSNumber` whose `CFGetTypeID` is `CFBooleanGetTypeID()` is not a number) → values → `CELRuleDefinitionCompiler.compile(_, source: .user)`. Map `.invalidPath` to `.invalidValue(path: "applies.path", …)`, `.appliesCondition` to `.celError(field: "applies.when", …)`, `.evaluation` to `.celError(field: "evaluate", …)`. The scanner runs only on text that `JSONSerialization` accepted. It reads string tokens with JSON escapes decoded and keeps a stack of key sets, one per open object. It uses a loop, not recursion. **`encode`**: a private `Encodable` document with the user-facing names, `JSONEncoder` with `[.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]`.
- [ ] **Step 4: Run, expect PASS.** Also run `CELFuzzTests` after the `SplitMix64` move.
- [ ] **Step 5: Commit** `feat(app): add CEL rule JSON codec`

---

### Task 5: Allow-risk probes for CEL rules

> **As built:** `AllowRisk` gained `.tooManyIdentitiesToCheck` (subject "too many process identities for the risk check to test"; `AllowRiskGate` title "Save a rule that could not be checked?"). The probes test at most `maximumProbeIdentities = 64` identities; above that the result is `.tooManyIdentitiesToCheck`. Identities also come from the applies-condition string constants. A Spotlight path identity is team `apple` and signing ID `com.apple.<name>`. Expected-value rule 2 below also counts `allowedProcessPaths`: an app allowed by path is a real responsible process for WebKit services, so `.responsibleProcessAllow` is the result.

**Files:**
- Create: `Shared/CEL/CELAllowRisk.swift`
- Test: `Tests/CELAllowRiskTests.swift`

**Interfaces:**
- Consumes: `CELRule`, `CELCompiledProgram.stringConstants`, `CELRuleDefinitionCompiler` (Task 3); `CELEvaluationContext`; `AllowRisk`, `spotlightIndexerSigningIDs`, `spotlightIndexerBinaryNames`, `defaultResponsibleProcessChecks`, `appleTeamID`.
- Produces:
  - `func allowRisk(for definition: CELRuleDefinition) -> AllowRisk`. A definition that does not compile returns `.noKnownRisk`: opfilter enforces it as deny-all, which allows no identity.
  - `func allowRisk(for rule: CELRule) -> AllowRisk`

Probe facts (named constants in the file):
- Probe child: path `/usr/local/bin/clearancekit-probe-child`, team `PROBETEAM0`, signing ID `uk.craigbass.clearancekit.probe.child`.
- Unrelated responsible: path `/Applications/ProbeUnrelated.app/Contents/MacOS/ProbeUnrelated`, team `PROBETEAM1`, signing ID `uk.craigbass.clearancekit.probe.unrelated`.
- Unsigned unknown: path `/tmp/clearancekit-probe-unsigned`, team `""`, signing ID `""`.
- Allowed identities from `stringConstants`: `team:signing` (one `:`) → that pair; a constant that starts with `/` → a path identity; any other constant → a team identity (signing ID `uk.craigbass.clearancekit.probe.any`) and a signing-ID identity (team `PROBETEAM2`).
- Probe path: `appliesPath` with each `**` component replaced by `probe`, each `*` by `probe`, each `?` by `p`.
- Each identity probe runs twice: as the process with no ancestors, and as the only ancestor of the probe child. Each probe runs with `READ` and with `WRITE`, operation `open`. The applies condition runs first; a false condition does not count. A probe is allowed when the evaluation returns `ALLOW` or `REQUIRE_AUTHORIZATION`.

| Risk, in order | Probe |
|---|---|
| `.spotlightIndexer` | each `spotlightIndexerSigningIDs` entry as team `apple`; each path constant whose last component is in `spotlightIndexerBinaryNames` (empty team and signing ID) |
| `.webKitService` | each `defaultResponsibleProcessChecks` entry, and each path constant whose last component equals a WebKit signing ID, with the unrelated responsible process |
| `.responsibleProcessAllow` | each WebKit service as the process, with each allowed identity as the responsible process |
| `.broadResponsibleProcessCheck` | the unsigned unknown process and each allowed identity that is not a WebKit service as the process, with each allowed identity as the responsible process; a risk only when the same probe with the unrelated responsible process is not allowed |
| `.signingIDFromAnyTeam` | each signing ID from the constants (also the signing part of `team:signing`) with an empty team ID |

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL allow risk")
struct CELAllowRiskTests {
    @Test("an indexer allow is a Spotlight risk in two spellings")
    // "process.signature in ['apple:com.apple.mds'] ? ALLOW : DENY" and "process.team_id == 'apple' && process.signing_id == 'com.apple.mds' ? ALLOW : DENY" → .spotlightIndexer
    @Test("an indexer ancestor allow is a Spotlight risk")       // "process.ancestors.exists(a, a.signing_id == 'com.apple.mdworker') ? ALLOW : DENY"
    @Test("an unchecked WebKit allow is a WebKit service risk in two spellings")
    @Test("a WebKit service allowed through its responsible app is a responsible process allow risk")
    @Test("a responsible check outside WebKit is a broad responsible process check")
    // "process.signature in ['T1:com.example.helper'] ? (responsible == null ? DENY : (responsible.signature in ['T2:com.example.app'] ? ALLOW : DENY)) : DENY"
    @Test("a signing ID with no team test is a signing-ID-from-any-team risk in two spellings")
    @Test("a deny-only rule has no known risk")
    @Test("a false applies condition hides the risk")             // when "access == WRITE && path == '/nowhere'"
    @Test("a definition that does not compile has no known risk")
    @Test("translated AllowRiskTests fixtures give the expected CEL risk")
}
```

The last test builds the `FAARule` fixtures of `Tests/AllowRiskTests.swift` (rule-level tests only), compiles each with `FAARuleTranslator.compile`, and expects `allowRisk(for: celRule)` to equal this value:
1. `allowRisk(for: faaRule)` when that is `.spotlightIndexer` or `.webKitService`.
2. Otherwise `.responsibleProcessAllow` when the rule keeps a responsible check that matches a WebKit service and `allowedSignatures` or `authorizedSignatures` is not empty. `allowRisk(for: FAARule)` never returns that case (`Shared/AllowRisk.swift:44-57`).
3. Otherwise `.noKnownRisk` when `allowRisk(for: faaRule) == .broadResponsibleProcessCheck` and the rule allows no identity: a rule that allows nothing gives no probe an allow.
4. Otherwise `allowRisk(for: faaRule)`.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the probes as private functions. Build one `CELEvaluationContext` per probe and evaluation.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add allow-risk probes for CEL rules`

---

### Task 6: `user_cel_rules` table

> **As built:** a `user_cel_rules` row that does not decode makes the load `.suspect` (fail closed), not only a skipped row.

**Files:**
- Modify: `opfilter/Database/DatabaseMigrations.swift`, `opfilter/Database/SignedTable.swift`, `opfilter/Database/Database.swift`, `opfilter/Policy/SignatureIssueResolution.swift`, `opfilter/Policy/PolicyRepository.swift` (protocol and typealias only), every `SignatureIssueResolution(...)` call site and test fake
- Test: `Tests/DatabaseTests.swift`, `Tests/DatabaseSignatureIssueResolutionTests.swift`

**Interfaces:**
- Consumes: `CELRuleDefinition` (Task 3).
- Produces:
  - `Migration(version: 16, name: "Create user CEL rules table", up: migration016CreateUserCELRules)`: `CREATE TABLE IF NOT EXISTS user_cel_rules (id TEXT PRIMARY KEY, definition TEXT NOT NULL)`. No rows.
  - `SignedTable.userCELRules` (`"user_cel_rules"`), with its `anyRowQuery`, `deleteAllStatement`, `canonicalContent` and `migrationSeedContent` (`nil`) cases.
  - `protocol UserCELRuleStore: AnyObject { func loadUserCELRulesResult() -> DatabaseLoadResult<CELRuleDefinition>; func saveUserCELRules(_ rules: [CELRuleDefinition]) }`, added to `PolicyDatabaseProtocol`.
  - `SignatureIssueResolution.userCELRules: TableReplacement<CELRuleDefinition>`
  - Row format: `definition` is the internal `Codable` JSON of the definition. Rows load `ORDER BY rowid`. A row that does not decode is skipped with a log line, so the table then fails signature verification. The signature is `canonicalJSON(rules, id: \.id)`.

- [ ] **Step 1: Write failing tests**

```swift
@Test("user CEL rules round trip through save and reopen")              // loadedRows(reopened.loadUserCELRulesResult()) == rules
@Test("a changed CEL rule row fails signature verification")            // UPDATE user_cel_rules SET definition = <other valid JSON> → .suspect
@Test("an empty user_cel_rules table with no signature is not suspect") // fresh database → .ok([])
@Test("upgrade from schema 15 keeps user_rules verified and creates an empty CEL table")
// save user rules; DROP TABLE user_cel_rules and DELETE FROM schema_migrations WHERE version = 16; reopen
// → loadUserRulesResult() == .ok(rules), loadUserCELRulesResult() == .ok([])
@Test("approving a signature issue writes suspect CEL rules back with a new signature")
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement**, following the `user_jail_rules` code paths in `Database.swift`.
- [ ] **Step 4: Run, expect PASS.** Also run `DatabaseSigningKeyAclMigrationTests`.
- [ ] **Step 5: Commit** `feat(opfilter): add signed user_cel_rules table`

---

### Task 7: Repository: CEL rules, lockdown, engine flag and FAARule compile gate

> **As built:** the lexer source limit is `CELLexer.maximumSourceLength` (262,144), so the too-long test expects `.sourceTooLong(limit: 262_144)`, not 16,384. `CELRuleSaveResult` also has `.invalidAuthorizationSessionDuration`: add and update reject a session length that is not finite or not greater than zero before any encode. Approving a signature issue runs the same check on each suspect CEL row and drops a row that fails, with a log line. `updateRule` of an unknown `FAARule` ID replies `true` (existing behaviour). The final review added the managed `CELEngineDecides` lock: `init` and `resync` take `managedCELEngineManagement: CELEngineManagement`, `celEngineDecides` is `true` while it is `.lockedOnByProfile`, and `setCELEngineDecides(_:)` returns `CELEngineSettingSaveResult` (`.saved` or `.refusedByManagedSetting`, which saves nothing).

**Files:**
- Create: `Shared/CEL/CELPolicySources.swift`
- Modify: `opfilter/Policy/PolicyRepository.swift`, `opfilter/Policy/SuspectRuleLockdown.swift`, `Shared/FeatureFlag.swift`, `Shared/XPCProtocol.swift` (`SignatureIssueNotification.suspectCELRulesData`), `opfilter/XPC/XPCServer.swift` (`applyAddRule`, `applyUpdateRule`), `clearancekit/App/PendingSignatureIssue.swift`
- Test: `Tests/PolicyRepositoryTests.swift`, `Tests/SignatureIssueNotificationCodingTests.swift`

**Interfaces:**
- Consumes: `UserCELRuleStore` (Task 6), `CELRuleDefinitionCompiler` (Task 3), `FAARuleTranslator.compile`.
- Produces:
  - `struct CELPolicySources { let builtinRules: [FAARule]; let managedRules: [FAARule]; let managedCELRules: [CELRuleDefinition]; let userRules: [FAARule]; let userCELRules: [CELRuleDefinition] }`. `userRules` ends with the locked-down suspect user rules; `userCELRules` ends with the locked-down suspect CEL rules.
  - `FeatureFlagID.celEngineDecides` (UUID from `uuidgen`), flag name `cel_engine_decides`.
  - `PolicyRepository`: `var celEngineDecides: Bool` (missing row → `true`), `func setCELEngineDecides(_ enabled: Bool)`, `func userCELRules() -> [CELRuleDefinition]`, `func managedCELRules() -> [CELRuleDefinition]`, `func addCELRule(_ definition: CELRuleDefinition) -> CELRuleSaveResult`, `@discardableResult func updateCELRule(_ definition: CELRuleDefinition) -> CELRuleSaveResult`, `func removeCELRule(ruleID: UUID)`, `func policySources() -> CELPolicySources`, `func encodedUserCELRules() -> NSData`. `init` and `resync` gain `managedCELRules: [CELRuleDefinition]` (default `[]` in `init`, like the other managed lists).
  - `enum CELRuleSaveResult: Equatable { case saved, duplicateID, ruleNotFound; case rejected(CELRuleCompileError) }`
  - `enum RuleSaveResult: Equatable { case saved, duplicateID, ruleNotFound; case compileFailed(CELError) }`. `addRule(_:)` and `updateRule(_:)` return it. `ServerMutationOutcome` gains `.compileFailed`.
  - `extension CELRuleDefinition { var lockedDown: CELRuleDefinition }`: same `id`, `title`, `ruleDescription`, `mitreTechniqueIDs`, `appliesPath`, `authorizationSessionDuration`; `appliesCondition: nil`; `evaluation: "DENY"`.

- [ ] **Step 1: Write failing tests**

```swift
@Test("celEngineDecides reads true when the row is missing")
@Test("setCELEngineDecides(false) writes the row and reads false")
@Test("a suspect feature flag table gives celEngineDecides true")
@Test("addCELRule saves a definition that compiles")                   // .saved; userCELRules() == [definition]; fake save count 1
@Test("addCELRule rejects a definition that does not compile and saves nothing")  // evaluate "true" → .rejected(.evaluation(.wrongResultType(expected: .decision, found: .bool))); save count 0
@Test("addCELRule rejects an invalid applies path")                    // .rejected(.invalidPath(.notAbsolute))
@Test("addCELRule rejects a duplicate ID")                             // .duplicateID
@Test("updateCELRule of an unknown ID gives ruleNotFound")
@Test("suspect user CEL rules enter the policy sources locked down")   // userCELRules == suspect.map(\.lockedDown); evaluation "DENY"; appliesCondition nil
@Test("suspect CEL rules raise a signature issue and appear in the notification")
@Test("policy sources keep built-in, managed and user rules apart")    // builtinRules == faaPolicy; userRules ends with locked-down suspect FAARules
@Test("addRule rejects a user FAARule whose CEL source is too long")
// FAARule with enough allowedSignatures to pass CELLexer.maximumSourceLength → .compileFailed(.sourceTooLong(limit: 262_144)); save count 0
@Test("updateRule rejects a user FAARule that fails CEL compile")
```

Notification coding test: `suspectCELRulesData` round trips, and a payload without the key decodes with empty data.

- [ ] **Step 2: Run, expect FAIL.**
There are no MCP CEL tools. MCP `FAARule` saves reach opfilter through `addRule` and `updateRule`, so this gate covers them.

- [ ] **Step 3: Implement.** Compile before the state change, outside `storage`. Add the flag to `applyFailClosedValuesForSuspectTables` with `enabled: true`. `featureFlagsSeededByMigrations` does not change. `applyAddRule` and `applyUpdateRule` return `.compileFailed` for `.compileFailed`, and the reply is `false`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(opfilter): store CEL rules and gate FAARule saves on CEL compile`

---

### Task 8: MDM CEL rules

> **As built:** the parser keeps an `AppliesPath` that is not valid, and the policy builder lists the rule as not enforced. An `AppliesWhen` that is present but not a string sets `appliesConditionIssue = .notText`, so the rule fails closed: deny-all on its `AppliesPath`, listed as a compile failure. Duplicate MDM CEL rule IDs are both enforced (no de-duplication). A session length that is not finite or not greater than zero gives 300. The final review added the managed `CELEngineDecides` key (`ManagedCELEngineDecidesParser.swift`, `ManagedCELEngineDecidesLoader.swift`): `true` locks the CEL engine on; `false`, a value that is not a plist boolean and an absent key are ignored. `main.swift` and `requestResync` load it.

**Files:**
- Create: `opfilter/Policy/ManagedCELRuleParser.swift`, `opfilter/Policy/ManagedCELRuleLoader.swift`
- Modify: `opfilter/Policy/ManagedListPreference.swift`, `opfilter/main.swift`, `opfilter/XPC/XPCServer.swift` (`requestResync`)
- Test: `Tests/ManagedCELRuleParserTests.swift`

**Interfaces:**
- Consumes: `CELRuleDefinition`, `MITRETechniqueID` (Task 3), `PathPatternValidator` (Task 2), `uuidV5`, `uuidV5URLNamespace`, `allowRisk(for: CELRuleDefinition)` (Task 5).
- Produces:
  - `func parseManagedCELRule(_ dict: [String: Any]) -> CELRuleDefinition?`
  - `func parseManagedCELRules(_ preferenceValue: Any?) -> ManagedListPreference<CELRuleDefinition>`
  - `enum ManagedCELRuleLoader { static func load() -> ManagedListPreference<CELRuleDefinition>; static func loadWithSync() -> ManagedListPreference<CELRuleDefinition> }`, preference key `CELRules`.
  - Keys: `ID`, `Title`, `Description`, `MITRE`, `AppliesPath`, `AppliesWhen`, `Evaluate`, `AuthorizationSessionSeconds`. Required: non-empty `Title` string, `AppliesPath` string, `Evaluate` string. `ID` absent or not a UUID → `uuidV5(namespace: uuidV5URLNamespace, name: "\(appliesPath)\n\(title)")`.
  - The parser does not compile CEL. A compile failure is the policy builder's job (Task 11).

- [ ] **Step 1: Write failing tests**

```swift
@Test("parses every key")
@Test("skips a dictionary with a missing required key", arguments: ["Title", "AppliesPath", "Evaluate"])  // nil
@Test("skips an empty title and a required key with the wrong type")
@Test("keeps an applies path that is not valid so the policy lists the rule as not enforced", arguments: ["", "etc", "/", "/etc//pam.d"])   // Review Focus 1
@Test("fails closed on an applies condition that is not text", arguments: ["<integer>1</integer>", "<array><string>true</string></array>"])
@Test("derives the ID from AppliesPath and Title when ID is absent")   // == uuidV5(namespace: uuidV5URLNamespace, name: "/etc/pam.d\nProtect PAM")
@Test("keeps the rule and drops an invalid MITRE ID")                  // ["T1556.003", "bad"] → [T1556.003]
@Test("uses 300 seconds for a session length that is missing, not a number, or not above zero")
@Test("parseManagedCELRules gives malformed for a value that is not an array")
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement**, with the same shape as `ManagedPolicyParser.swift` and `ManagedPolicyLoader.swift`. The loader logs each rule whose `allowRisk(for:)` is not `.noKnownRisk`. `main.swift` loads at start-up and passes `managedCELRules` to `PolicyRepository`. `requestResync` reloads with `.resolved(keeping: context.policyRepository.managedCELRules())`.
- [ ] **Step 4: Run, expect PASS.** Also run `ManagedLoaderTests`.
- [ ] **Step 5: Commit** `feat(opfilter): read MDM CEL rules`

---

### Task 9: XPC selectors, CEL rule stream and app client

> **As built:** `CELRuleListState` also carries `readiness: CELRuleListReadiness` (`configured`, `serviceNotConfigured`) and, from the final review, `celEngineManagement: CELEngineManagement` (`userSetting`, `lockedOnByProfile`). A rule that does not encode is left out of the state with a fault log. `setCELEngineDecides` replies `false` when the profile lock refuses it.

**Files:**
- Create: `Shared/CELRuleXPCTypes.swift`, `opfilter/XPC/CELRuleBroadcaster.swift`, `clearancekit/App/CELRuleStreamSession.swift`
- Modify: `Shared/XPCProtocol.swift`, `opfilter/XPC/XPCServer.swift`, `opfilter/main.swift`, `clearancekit/App/XPCClient.swift`, `clearancekit/App/XPCPushReceivers.swift`
- Test: `Tests/CELRuleXPCTypesCodingTests.swift`, `Tests/CELRuleBroadcasterTests.swift`, `Tests/CELRuleStreamSessionTests.swift`, `Tests/XPCClientCELRuleGateTests.swift`

**Interfaces:**
- Consumes: `PolicyRepository` CEL methods and `CELRuleSaveResult` (Task 7), `CELRuleCompileFailure` and `CELRuleDefinitionCompiler.compileFailures` (Task 3), `XPCPayloadDecoder`.
- Produces:
  - `@objc(CELRuleSaveOutcome) final class CELRuleSaveOutcome: NSObject, NSSecureCoding` with `kind: CELRuleSaveOutcomeKind`, `field: String?`, `errorText: String?`. `enum CELRuleSaveOutcomeKind: String { case saved, duplicateID, ruleNotFound, invalidPayload, rejected, notConfigured }` is encoded as its raw string and decoded back to the enum.
  - `@objc(CELRuleListState) final class CELRuleListState: NSObject, NSSecureCoding` with `userRulesData: Data`, `managedRulesData: Data`, `compileFailuresData: Data` (internal `Codable` JSON) and `celEngineDecides: Bool`.
  - `enum CELRuleXPCClasses { static let saveOutcome; static let listState }` (allowed-class sets).
  - `ServiceProtocol`: `addCELRule(_ definition: NSData, withReply reply: @escaping (CELRuleSaveOutcome) -> Void)`, `updateCELRule(_ definition: NSData, withReply reply: @escaping (CELRuleSaveOutcome) -> Void)`, `removeCELRule(_ ruleID: NSUUID, withReply reply: @escaping (Bool) -> Void)`, `beginCELRuleStream(withReply reply: @escaping (CELRuleListState) -> Void)`, `setCELEngineDecides(_ enabled: Bool, withReply reply: @escaping (Bool) -> Void)`.
  - `ClientProtocol.celRulesUpdated(_ state: CELRuleListState)`, sent only to clients that called `beginCELRuleStream`. The subscription ends when the connection closes. There is no end selector.
  - `final class CELRuleBroadcaster: @unchecked Sendable` with `init(stateSnapshot: @escaping @Sendable () -> CELRuleListState, deliver: @escaping @Sendable (NSXPCConnection, CELRuleListState) -> Void = …)`, `addClient(_:)`, `removeClient(_:)`, `beginStream(for:) -> CELRuleListState`, `broadcastCurrentState()`.
  - `XPCClient`: published `userCELRules`, `managedCELRules`, `celRuleCompileFailures`, `celEngineDecides` (starts `true`), `celRuleListAvailability: CELRuleListAvailability` (`awaitingFirstState`, `received`, `serviceBuildNotConfirmed`); `func addCELRule(_ definition: CELRuleDefinition) async throws`, `func updateCELRule(_ definition: CELRuleDefinition) async throws`, `func removeCELRule(ruleID: UUID) async throws`, `func setCELEngineDecides(_ enabled: Bool) async throws`. Each write throws `PolicyServiceError.serviceBuildNotConfirmed` and sends nothing unless `.sameBuild`. A save that opfilter does not apply throws `enum CELRuleSaveFailure: Error, Equatable { case duplicateID, ruleNotFound, invalidPayload, notConfigured; case rejected(field: String, message: String) }`.
  - `@MainActor final class CELRuleStreamSession` with `init(sendBegin: @escaping @MainActor () -> Void)`, `connectionStarted()`, `serviceBuildReported(_:)`. It sends `beginCELRuleStream` one time per connection, after `.sameBuild`.

- [ ] **Step 1: Write failing tests**

```swift
@Test("save outcome and list state round trip through secure coding")
@Test("the broadcaster sends state only to subscribed clients")
@Test("the broadcaster drops a client on removeClient")
@Test("beginStream returns the current state")
@Test("the stream session sends begin once after the same build is reported")
@Test("the stream session sends nothing for a different or unknown build")
@Test("a new connection allows one new begin")
@Test("addCELRule throws serviceBuildNotConfirmed and sends nothing before the build is confirmed")   // same seam as XPCClientCELShadowModeGateTests
@Test("setCELEngineDecides throws serviceBuildNotConfirmed and sends nothing for a different build")
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `XPCServer` handlers decode with `XPCPayloadDecoder.decode(CELRuleDefinition.self, from:operation:)` (an undecodable payload replies `.invalidPayload`), call the repository on `serverQueue`, then call `applyPolicyToFilter()` and `celRuleBroadcaster.broadcastCurrentState()`. A `.rejected` result replies `kind .rejected` with `field` `applies.path`, `applies.when` or `evaluate` and the error text. `setCELEngineDecides` calls `setCELEngineDecides`, `applyPolicyToFilter()` and `broadcastCurrentState()`. `requestResync` also calls `broadcastCurrentState()`. In `main.swift`, the state snapshot reads the repository; compile failures come from `CELRuleDefinitionCompiler.compileFailures` over the MDM and user CEL rules until Task 13 changes this to the deciding policy. Register the new classes in the `NSXPCInterface` allowed-class sets on both sides. `XPCClient` decodes the list state and clears it in `connectionStarted`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add CEL rule XPC selectors and stream`

---

### Task 10: CEL decision details

> **As built:** a `REQUIRE_AUTHORIZATION` result whose checked process is `.unknownResponsible` becomes a deny when the verdict is built, before the combine step. The checked process includes loads in the applies condition, so a rule whose applies condition alone reads a null `responsible` also denies.

**Files:**
- Create: `Shared/CEL/CELPolicyDecision.swift` (move `CELPolicyDecision` out of `CELPolicy.swift`)
- Modify: `Shared/CEL/CELPolicy.swift`, `Shared/CEL/CELEvaluationContext.swift`, `Shared/CEL/CELTreeInterpreter.swift`, `opfilter/Filter/CELShadowEvaluator.swift`
- Test: `Tests/CELPolicyTests.swift`, `Tests/FAARuleTranslationEquivalenceTests.swift`, `Tests/CELShadowEvaluatorTests.swift`

**Interfaces:**
- Consumes: `CELRuleIdentity`, `CELRule.title` (Task 3); `AuthorizationSessionRequirement`.
- Produces:
  - `CELProcessFacts` gains `Equatable`.
  - `enum CELCheckedProcess: Equatable, Sendable { case itself; case responsible(CELProcessFacts); case unknownResponsible }`
  - `struct CELRuleVerdict: Equatable, Sendable { let decision: CELDecision; let rule: CELRuleIdentity; let checkedProcess: CELCheckedProcess; let sessionDuration: TimeInterval; let additionalSessions: [AuthorizationSessionRequirement] }`
  - `enum CELPolicyDecision: Equatable, Sendable { case noRuleApplies; case decided(CELRuleVerdict); case failed(CELError, rule: CELRuleIdentity) }`
  - `enum CELPolicyDecisionSummary: Equatable, Sendable { case noRuleApplies; case decided(CELDecision, ruleID: UUID); case failed(ruleID: UUID) }` and `CELPolicyDecision.summary`. Existing tests compare `decide(...).summary` with the old values.
  - `CELEvaluationContext.startRuleEvaluation()` and `var checkedProcess: CELCheckedProcess`.

Checked-process rule: every evaluated load of the `responsible` variable records it. A known responsible process records `.responsible(facts)`. A null one records `.unknownResponsible`. No load gives `.itself`. `CELPolicy` calls `startRuleEvaluation()` before the applies condition of each rule and reads `checkedProcess` after the evaluation.

Session rule, the same as `requiringSessions(of:)` in `Shared/FAAPolicy.swift:787`: when the left decision is `REQUIRE_AUTHORIZATION` and the right one is not a denial, the result keeps the left verdict and appends each session of the right decision whose `rulePrefix` is not already present. The primary session of a verdict is `(rule.appliesPath, sessionDuration)`.

- [ ] **Step 1: Write failing tests**

```swift
// CELPolicyTests
@Test("a rule that never loads responsible reports itself")
@Test("a rule that loads a known responsible process reports it with its facts")
@Test("a rule that finds responsible null reports unknownResponsible")
@Test("the checked process resets between rules")         // rule A reads responsible in a false applies condition; rule B decides → .itself
@Test("the verdict carries title, source, applies path and session duration")
@Test("two REQUIRE_AUTHORIZATION rules on primary and secondary paths keep both sessions")
// rules "/a" (60 s) and "/b" (120 s) → verdict rule "/a", additionalSessions == [AuthorizationSessionRequirement(rulePrefix: "/b", sessionDuration: 120)]
@Test("subtree reach with two REQUIRE_AUTHORIZATION rules beneath keeps both sessions")

// FAARuleTranslationEquivalenceTests
@Test("CELPolicy gives the same checked process and sessions as checkFAAPolicy")
// for every scenario: map PolicyDecision.checkedProcess and .authorizationSessions; compare with the verdict
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Record the load in the `.loadVariable(.responsible)` branch of the interpreter (`CELTreeInterpreter.swift:261`). Change the comparison in `CELShadowEvaluator` to use `summary`.
- [ ] **Step 4: Run, expect PASS.** Also run `CELShadowEvaluatorTests` and `CELBenchmarkTests` (Release, see Task 9 of the #201 plan) and report the mean and p99 if they are above 2 µs or 10 µs.
- [ ] **Step 5: Commit** `feat(cel): supply checked process, sessions and rule identity in CEL decisions`

---

### Task 11: Deciding policy and decision mapping

> **As built:** at equal specificity, `CELPolicy` puts rules with an applies condition first (the same as `checkFAAPolicy` puts `enforceOnWriteOnly` first), then the tier order below. A user rule with a condition therefore wins over an MDM rule without one at equal specificity. A definition with `appliesConditionIssue` fails closed like a CEL error. MDM definitions with an invalid path reach the builder and are listed as `.notEnforced`. `readsAncestors` and `readsResponsible` are stored on `CELRule` (Task 3).

**Files:**
- Create: `Shared/CEL/CELDecidingPolicy.swift`, `Shared/CEL/CELPolicyDecisionMapping.swift`
- Test: `Tests/CELDecidingPolicyTests.swift`, `Tests/CELPolicyDecisionMappingTests.swift`, `Tests/CELDecidingEquivalenceTests.swift`

**Interfaces:**
- Consumes: `CELPolicySources` (Task 7), `CELRuleDefinitionCompiler`, `CELRuleCompileFailure` (Task 3), `CELPolicyDecision`, `CELRuleVerdict` (Task 10), `FAARuleTranslator.compile`.
- Produces:
  - `enum CELRuleResponsibleUse: Equatable, Sendable { case noCELRuleReadsResponsible, aCELRuleReadsResponsible }`
  - `enum CELPathClassification: Equatable { case noRuleApplies; case processLevelOnly(CELRuleIdentity); case ancestryRequired(CELRuleIdentity) }`
  - `struct CELDecidingPolicy: @unchecked Sendable { let faaRules: [FAARule]; let policy: CELPolicy; let compileFailures: [CELRuleCompileFailure]; let responsibleUse: CELRuleResponsibleUse; let mutePatterns: [String] }`. `@unchecked` because `FAARule` is a public type with no `Sendable` declaration; every stored property is immutable. `init(_ sources: CELPolicySources)` is in an extension, so the memberwise `init` stays available to tests.
  - `func classify(path: String, secondaryPath: String?, reach: OperationReach) -> CELPathClassification`. It mirrors `classifyPaths` in `Shared/FAAPolicy.swift:856`: the first rule in policy order whose path applies names the result; a rule needs ancestry when its applies condition or evaluation reads process or responsible ancestors (`CELAnalysis`).
  - `enum CELPolicyDecisionMapping { static func policyDecision(_ decision: CELPolicyDecision) -> PolicyDecision }`
  - `static let denyAll: CELCompiledProgram` (in `CELDecidingPolicy.swift`), built from a typed expression `constant(index: 0)` over the constant `.decision(.deny)`, source `"DENY"`. It does not call the compiler.

Build rules:
- Order: `builtinRules`, `managedRules`, `managedCELRules`, `userRules`, `userCELRules`. `faaRules` is `builtinRules + managedRules + userRules`.
- A translated `FAARule` that fails to compile → a deny-all `CELRule` on its `protectedPathPrefix` with its `doubleStarParentMatching`, and a failure with `.deniesAllAccess`.
- A CEL definition that fails with a CEL error → a deny-all `CELRule` on its `appliesPath` with `.allNestedDirectories`, and a failure with `.deniesAllAccess`.
- A CEL definition with `.invalidPath` → no rule, and a failure with `.notEnforced` (Review Focus 1).
- `responsibleUse` is `.aCELRuleReadsResponsible` when the analysis of any compiled MDM or user CEL rule has `variablesRead.contains(.responsible)`. Translated rules do not count.
- `mutePatterns` is `faaRules.map(\.protectedPathPrefix)` followed by the `appliesPath` of each CEL rule in the policy.

Mapping (`criterion` is `"CEL: \(title)"`):

| `CELPolicyDecision` | `PolicyDecision` |
|---|---|
| `.noRuleApplies` | `.noRuleApplies` |
| `.decided` `allow` | `.allowed(ruleID:, ruleName: appliesPath, ruleSource:, matchedCriterion: criterion, checkedProcess:)` |
| `.decided` `deny` | `.denied(…, allowedCriteria: criterion, checkedProcess:)` |
| `.decided` `requireAuthorization`, checked process itself or responsible | `.requiresAuthorization(…, criterion: criterion, sessionDuration:, checkedProcess: IdentifiedProcess, additionalSessions:)` |
| `.decided` `requireAuthorization`, `.unknownResponsible` | `.denied(…, allowedCriteria: "\(criterion): known responsible process required", checkedProcess: .unknownResponsible)` |
| `.failed` | `.denied(…, allowedCriteria: "\(criterion): evaluation failed", checkedProcess: .itself)` |

- [ ] **Step 1: Write failing tests**

```swift
// CELDecidingPolicyTests
@Test("rule order is built-in, MDM FAA, MDM CEL, user FAA, user CEL")   // policy.rules.map(\.id)
@Test("an MDM CEL rule wins over a user FAARule at equal specificity")
@Test("a CEL rule that fails to compile denies every access on its path and is listed")
@Test("an FAARule that fails to compile denies on its path and is listed")   // 1,000 signatures → sourceTooLong
@Test("a definition with an invalid applies path is left out and listed as not enforced")  // "" → decide("/anything") == .noRuleApplies
@Test("a CEL rule that reads process ancestors classifies as ancestryRequired")
@Test("a CEL rule that reads responsible ancestors classifies as ancestryRequired")
@Test("a CEL rule with no ancestor reads classifies as processLevelOnly")
@Test("subtree reach counts CEL rules beneath the path")
@Test("a user or MDM CEL rule that reads responsible sets aCELRuleReadsResponsible")
@Test("translated rules alone give noCELRuleReadsResponsible")
@Test("mute patterns list FAARule paths, then CEL applies paths")

// CELPolicyDecisionMappingTests — one test for each table row, with the exact strings
@Test("REQUIRE_AUTHORIZATION with an unknown responsible process maps to a deny")   // Review Focus 4

// CELDecidingEquivalenceTests
@Test("with FAARules only, the mapped CEL decision equals checkFAAPolicy for every scenario")
// sources: builtin faaPolicy, user FAARuleTranslationEquivalenceTests.handBuiltRules; scenarios: FAARuleTranslationEquivalenceTests.scenarios
// compare kind, ruleID, ruleName, ruleSource, checkedProcess and authorizationSessions (not the criterion text)
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): build one deciding CEL policy and map its decisions`

---

### Task 12: Pipeline decides with the enforced policy

> **As built:** a false applies condition gives `noRuleApplies` with an allow that is **not** cached: a cached read allow under `access == WRITE` would let a later write skip the rule. The test name below that says "a cacheable allow" is out of date. The final review added a test: a globally allowed event under `.cel` with an MDM or user CEL rule that reads `responsible` responds with `cache == false`.

**Files:**
- Create: `opfilter/Filter/EnforcedPolicy.swift`, `opfilter/Filter/PolicyDecider.swift`
- Modify: `opfilter/Filter/FileAuthPipeline.swift`, `opfilter/Filter/FAAFilterInteractor.swift`, `opfilter/Filter/CELEventBinding.swift`, `opfilter/Filter/CELShadowEvaluator.swift`, `opfilter/Filter/CELShadowMetrics.swift`, `Shared/PipelineMetricsSnapshot.swift`, `opfilter/XPC/XPCServer.swift` (`pushMetrics`, `currentRules()` call sites), `opfilter/main.swift` (`policyProvider`)
- Test: `Tests/EnforcedPolicyTests.swift`, `Tests/PolicyDeciderTests.swift`, `Tests/FileAuthPipelineCELEngineTests.swift`, `Tests/FileAuthPipelineTests.swift`, `Tests/FileAuthPipelineAuthorizationTests.swift`, `Tests/FAAFilterInteractorTests.swift`, `Tests/CELShadowEvaluatorTests.swift`, `Tests/PipelineMetricsSnapshotCodingTests.swift`

**Interfaces:**
- Consumes: `CELDecidingPolicy`, `CELPathClassification`, `CELPolicyDecisionMapping` (Task 11).
- Produces:
  - `enum CELEngineSetting { case decides, doesNotDecide }`
  - `enum EnforcedPolicy: @unchecked Sendable { case currentEngine([FAARule]); case cel(CELDecidingPolicy) }` with `static func make(_ deciding: CELDecidingPolicy, setting: CELEngineSetting) -> EnforcedPolicy`, `var rules: [FAARule]`, `var mutePatterns: [String]`, `func classify(path: String, secondaryPath: String?, reach: OperationReach) -> EnforcedClassification`.
  - `enum EnforcedClassification { case noRuleApplies; case processLevelOnly(DroppedEventRule); case ancestryRequired(DroppedEventRule) }` with `struct DroppedEventRule { let id: UUID; let name: String; let source: RuleSource }`.
  - `struct PolicyQuery { let path: String; let secondaryPath: String?; let reach: OperationReach; let accessKind: AccessKind; let operation: String; let subject: PolicySubject; init(event: FileAuthEvent, subject: PolicySubject) }`
  - `CELEventBinding.request(for query: PolicyQuery) -> CELPolicyRequest` replaces `request(for:subject:)`.
  - `enum PolicyDecider { static func decide(_ query: PolicyQuery, policy: EnforcedPolicy, allowlist: [AllowlistEntry], ancestorAllowlist: [AncestorAllowlistEntry]) -> PolicyDecision }`. The global allowlist and ancestor allowlist checks run first, the same as `evaluateAccess`. Then `.currentEngine(let rules)` calls `checkFAAPolicy` over `rules`, and `.cel(let deciding)` calls `CELPolicyDecisionMapping.policyDecision(deciding.policy.decide(CELEventBinding.request(for: query)))`.
  - `FileAuthPipeline.init` parameter `policyProvider: @escaping @Sendable () -> EnforcedPolicy` replaces `rulesProvider`. `SlowWorkItem.policy: EnforcedPolicy` replaces `rules`.
  - `FAAFilterInteractor`: `init(initialPolicy: EnforcedPolicy = .currentEngine(faaPolicy), …)`, `currentPolicy() -> EnforcedPolicy`, `updatePolicy(_ policy: EnforcedPolicy)`. `currentRules()` is removed; call sites use `currentPolicy().rules`.
  - `CELShadowSubmission { let event: FileAuthEvent; let policy: EnforcedPolicy }`. `CELShadowMetrics.shadowCELOnlyCount: UInt64` and `PipelineMetricsSnapshot.shadowCELOnlyCount` (decoded only when present).

Pipeline changes:
- Hot path: `policy.classify(...)` replaces `classifyPaths(...)`. Both rule branches call `PolicyDecider.decide`.
- Dropped event: the denial names `DroppedEventRule.id`, `.name` and `.source`.
- Cache gate: `allowIsCacheable(for:policy:)` returns `false` when `event.cachesAllowResponse` is false, when any `policy.rules` rule checks the responsible process of this process (unchanged), or when the policy is `.cel` with `responsibleUse == .aCELRuleReadsResponsible`.
- Shadow evaluator: it classifies with `classifyPaths` over `policy.rules`. When that is `.noRuleApplies` and the policy is `.cel` with a classification that is not `.noRuleApplies`, it adds one to `shadowCELOnlyCount` and stops. Otherwise it compares as today.

- [ ] **Step 1: Write failing tests**

```swift
// EnforcedPolicyTests
@Test("doesNotDecide gives the current engine with the same FAARules")
@Test("mute patterns include CEL applies paths only when CEL decides")

// PolicyDeciderTests
@Test("with FAARules only, the CEL engine gives the same decision as the current engine for every scenario")
// FAARuleTranslationEquivalenceTests.scenarios; compare kind, ruleID, ruleName, ruleSource, checkedProcess, sessions
@Test("the global allowlist allows before either engine runs")

// FileAuthPipelineCELEngineTests — each test calls pipeline.stop()
@Test("a CEL-only rule denies and the response is false")
@Test("a CEL-only rule allows and the allow is not cacheable")
@Test("REQUIRE_AUTHORIZATION on the process hands the process subject to the authorization handler")
@Test("REQUIRE_AUTHORIZATION on the responsible process hands the responsible subject to the authorization handler")
@Test("a false applies condition gives noRuleApplies and an allow that is not cached")
@Test("an evaluation error denies")                       // CELDecidingPolicy memberwise init with a rule whose evaluation is a FakeFailingExpression
@Test("a CEL rule that reads ancestors goes to the slow path")
@Test("a user CEL rule that reads responsible makes a noRuleApplies allow not cacheable")
@Test("an MDM or user CEL rule that reads responsible makes a globally allowed allow not cacheable")
@Test("without a CEL rule that reads responsible, cacheability equals the current engine")
@Test("a dropped event on a CEL-only path is denied with the CEL rule ID and path")
@Test("the slow path decides with the policy captured at classification")   // Review Focus 5: provider returns A (CEL deny, ancestry) then B (allow)

// CELShadowEvaluatorTests
@Test("with the CEL engine an event that only a CEL rule covers counts as CEL only and writes no mismatch")
// shadowMetrics().shadowCELOnlyCount == 1, shadowEvaluatedCount == 0
```

Update every `FileAuthPipeline(...)` call site in the tests from `rulesProvider: { rules }` to `policyProvider: { .currentEngine(rules) }`.

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.** Also run the full `FileAuthPipelineTests`, `FileAuthPipelineAuthorizationTests`, `FAAFilterInteractorTests`, `CELShadowEvaluatorTests` suites.
- [ ] **Step 5: Commit** `feat(opfilter): decide file access with the CEL policy behind cel_engine_decides`

---

### Task 13: Mute set, adapter and policy wiring

**Files:**
- Modify: `opfilter/EndpointSecurity/PathMuteController.swift`, `opfilter/EndpointSecurity/ESInboundAdapter.swift`, `opfilter/XPC/XPCServer.swift`, `opfilter/main.swift`
- Test: `Tests/PathMuteControllerTests.swift`, `Tests/EnforcedPolicyTests.swift`

**Interfaces:**
- Consumes: `EnforcedPolicy`, `CELEngineSetting` (Task 12), `CELDecidingPolicy` (Task 11), `PolicyRepository.policySources()` and `celEngineDecides` (Task 7), `CELRuleBroadcaster` (Task 9).
- Produces:
  - `PathMuteController.updatePolicy(patterns: [String])` and `start(client: OpaquePointer, patterns: [String])` replace the `[FAARule]` forms.
  - `ESInboundAdapter.updatePolicy(_ policy: EnforcedPolicy)` and `start(initialPolicy: EnforcedPolicy, onXProtectChanged:)`.
  - `XPCServer` keeps the last `CELDecidingPolicy` (lock-protected) for the CEL rule list state.

- [ ] **Step 1: Write failing tests**

```swift
// PathMuteControllerTests (update the existing call sites to patterns:)
@Test("updatePolicy mutes a CEL applies path")            // updatePolicy(patterns: ["/opt/cel-only"]) → same mute calls as an FAARule on that path
// EnforcedPolicyTests
@Test("make with decides gives the CEL policy, with doesNotDecide the FAARules of the same build")
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** `applyPolicyToFilter()`: build `CELDecidingPolicy(policyRepository.policySources())` on `serverQueue`, store it, pass `EnforcedPolicy.make(deciding, setting: celEngineDecides ? .decides : .doesNotDecide)` to `adapter.updatePolicy`, call `celShadowEvaluator.policyChanged(policy.rules)`. The adapter keeps its order: mute update, interactor update, ES cache clear. The list-state snapshot in `main.swift` now reads `compileFailures` from the stored deciding policy. Start-up in `main.swift` builds the initial policy the same way.
- [ ] **Step 4: Run, expect PASS.** Build opfilter: `xcodebuild build -scheme opfilter -destination 'platform=macOS'`, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Commit** `feat(opfilter): mute CEL rule paths and build the deciding policy on each change`

---

### Task 14: App screens

> **As built:** turning "CEL engine decides" OFF needs Touch ID (`CELRuleStore.setEngineMode`); turning it ON does not. When `CELRuleListState.celEngineManagement` is `.lockedOnByProfile`, the toggle is disabled and the app says that the organization manages the setting. No MCP CEL tools were built; the allow-risk check runs in the app JSON screen only.

**Files:**
- Create: `clearancekit/Configure/CELRules/CELRuleServiceProtocol.swift`, `clearancekit/Configure/CELRules/CELRuleStore.swift`, `clearancekit/Configure/CELRules/CELRuleTemplate.swift`, `clearancekit/Configure/CELRules/TranslatedRuleDisplay.swift`, `clearancekit/Configure/CELRules/CELRulesView.swift`, `clearancekit/Configure/CELRules/CELRuleJSONEditorView.swift`, `clearancekit/Configure/CELRules/FAARuleJSONView.swift`
- Modify: `clearancekit/Configure/Policy/PolicyView.swift`, `clearancekit/Configure/AllowRiskGate.swift` (`RiskReviewItem.items(for definitions:)`), `clearancekit/App/ContentView.swift` (engine toggle), `clearancekit/App/clearancekitApp.swift` (environment object), `clearancekit/App/DatabaseSignatureIssueView.swift` (suspect CEL rule titles), `clearancekit/Monitor/CELShadow/CELShadowView.swift` (CEL-only counter), `clearancekit.xcodeproj/project.xcproj` (exclusions for the three view files)
- Test: `Tests/CELRuleStoreTests.swift`, `Tests/TranslatedRuleDisplayTests.swift`, `Tests/CELRuleTemplateTests.swift`, `Tests/AllowRiskGateTests.swift`

**Interfaces:**
- Consumes: `CELRuleJSONCodec` (Task 4), `allowRisk(for: CELRuleDefinition)` (Task 5), `XPCClient` CEL members (Task 9), `FAARuleTranslator.translate`, `AllowRiskGate`, `Authenticate`.
- Produces:
  - `@MainActor protocol CELRuleServiceProtocol: AnyObject { func addCELRule(_ definition: CELRuleDefinition) async throws; func updateCELRule(_ definition: CELRuleDefinition) async throws; func removeCELRule(ruleID: UUID) async throws }`. `XPCClient` conforms.
  - `enum CELRuleSaveMode { case add, update }`
  - `@MainActor final class CELRuleStore: ObservableObject { init(service: CELRuleServiceProtocol, authenticate: @escaping Authenticate); func save(_ definition: CELRuleDefinition, mode: CELRuleSaveMode) async throws; func remove(_ definition: CELRuleDefinition) async throws }`. Touch ID (`authenticate`) runs before the service call. The view sends the save through `AllowRiskGate.submit(RiskReviewItem.items(for: [definition])) { … }` first.
  - `RiskReviewItem.items(for definitions: [CELRuleDefinition]) -> [RiskReviewItem]` (label: title).
  - `enum CELRuleTemplate { static func newRuleJSON(id: UUID) -> String }`. The view passes `UUID()`.
  - `enum TranslatedRuleDisplay { static func definition(for rule: FAARule) -> CELRuleDefinition; static func legacyNote(for rule: FAARule) -> String? }`. Note text: ``"Moves of directories below `**` are not checked (legacy rule)."``

Screens (layout is left to the builder; copy is product copy):
- Policy area: a "CEL rules" list of user and MDM CEL rules with title, MITRE IDs, path and an "Enforced" / "Not enforced" badge (not enforced when `celEngineDecides` is false), plus the compile failures. The list shows a "Needs the same opfilter build" state when `celRuleListAvailability == .serviceBuildNotConfirmed`.
- "New rule" and "Edit" open the JSON screen: monospaced text, "Check" runs `CELRuleJSONCodec.decode` and shows each error with its path, or its line and column. "Save" is enabled only after a clean check of the current text. "Edit" starts from `CELRuleJSONCodec.encode`.
- Each `FAARule` row gets "View as JSON": read-only `CELRuleJSONCodec.encode(TranslatedRuleDisplay.definition(for:))` and the legacy note when there is one.
- Advanced settings: "CEL engine decides" toggle next to the CEL shadow toggle, on by default, disabled unless `.sameBuild`.
- CEL differences screen (`clearancekit/Monitor/CELShadow/CELShadowView.swift`): show `shadowCELOnlyCount` next to the other counters.

- [ ] **Step 1: Write failing tests**

```swift
@Test("save authenticates before it sends")                // FakeAuthenticate and FakeCELRuleService record the order
@Test("a failed authentication sends nothing")
@Test("update sends updateCELRule")
@Test("risk review items use the title and the CEL allow risk")
@Test("the translated display uses the path as title and the translator source")
// title == rule.protectedPathPrefix, appliesPath == protectedPathPrefix, description "", mitre [], condition and evaluation == FAARuleTranslator.translate(rule), session == rule.authorizationSessionDuration
@Test("a stopAtDoubleStar rule shows the legacy note and an allNestedDirectories rule shows none")
@Test("every built-in rule's translated JSON decodes back to an equal definition")   // faaPolicy.map → encode → decode == definition
@Test("the new rule template decodes with the given ID")
```

- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the store, the helpers, then the views. Add the three view files to the `clearancekitTests` exclusions.
- [ ] **Step 4: Run tests, expect PASS.** Build the app: `xcodebuild build -scheme clearancekit -destination 'platform=macOS'`, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Manual check (owner).** Install the same build of the app and opfilter. Save the spec example rule with `"evaluate": "DENY"` on a test directory; write a file there and see the deny in the audit log with `CEL: <title>`. Turn "CEL engine decides" off; the same write is allowed and the badge reads "Not enforced". Open "View as JSON" on the `/etc/pam.d` built-in rule.
- [ ] **Step 6: Commit** `feat(app): add CEL rule list, JSON screen and engine toggle`
