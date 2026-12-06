# Clean-Room CEL Engine and Shadow Mode Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a CEL engine written from scratch in Swift, a translator from `FAARule` to CEL, and a shadow mode with a differences screen that compares CEL decisions against the current FAA engine. CEL makes no allow or deny decision.

**Architecture:** The front end (lexer → parser → type checker) lowers each expression to one typed IR. A tree interpreter evaluates the IR behind the `CELCompiledExpression` protocol, so a bytecode VM can replace the interpreter later. `CELPolicy` mirrors `checkFAAPolicy` rule selection. An opfilter adapter runs both engines on a bounded background queue after the ES response, records mismatches in a ring buffer, and streams them to an app screen over opt-in XPC.

**Tech Stack:** Swift, Foundation (basic types only in `Shared/CEL/`), Swift Testing, NSXPC, SwiftUI. No third-party dependency.

**Spec:** `docs/superpowers/specs/2026-12-06-cel-engine-design.md`. Issue #201.

## Global Constraints

- ADR-O09 and AR-51: no Swift package and no new dependency of any kind.
- `Shared/CEL/` is pure Swift: no I/O, no `EndpointSecurity`, `AppKit`, `SwiftUI`, `SQLite`, `os`.
- No `fatalError`, `precondition` or force-unwrap in new CEL code on any path that input reaches. Errors are typed values.
- Language subset: types `bool`, `int`, `string`, `list`, `null`, process records, decision constants; operators `== != < <= > >=`, `&& || !`, `? :`, `in`; functions `startsWith`, `endsWith`, `contains`, `size`; macros `exists`, `all`. Not included: `matches_glob`, `matches()`, `map`, `filter`, maps, timestamps, durations, `double`, `uint`, `bytes`.
- Decision constants: `ALLOW`, `DENY`, `REQUIRE_AUTHORIZATION`. Access constants: `READ`, `WRITE`.
- Performance target: mean ≤ 2 µs and p99 ≤ 10 µs per rule evaluation, release build, Apple silicon.
- Shadow mode never changes a decision, never blocks the pipeline and never adds work to the AUTH path before `respond`.
- Shadow feature flag is off by default. The flag ID comes from `uuidgen`.
- New UUIDs come from `uuidgen`. Never write a UUID by hand.
- Tests: Swift Testing (`@Suite`, `@Test`, `#expect`). Fakes are `Fake…`, private, nested in the test file. TDD: one failing assertion at a time.
- Test command: `xcodebuild test -scheme clearancekitTests -destination 'platform=macOS' -only-testing:clearancekitTests/<SuiteType>`.
- Folder target membership: files in `Shared/` compile into the app, opfilter and tests. Files in `opfilter/` compile into opfilter and tests. New files need no project file change. SwiftUI views in `clearancekit/` must be added to the `clearancekitTests` exclusions in `clearancekit.xcodeproj/project.xcproj`, as `MetricsView.swift` is.
- Code style: CLAUDE.md "Swift Conventions". Enums over booleans, guard clauses, no `else` after `return`.

## Review Focus

1. **Rule text that contains quotes, backslashes or non-ASCII characters** (a path such as `/Users/x/"odd"\dir` or `/Users/zoë`). Expected: the translator escapes the text so that the CEL string literal has the same value. Test in Task 8.
2. **A process with no code signature** (`team_id == ""`, `signing_id == ""`). Expected: the same decision as `checkFAAPolicy` for every rule field, including `requireValidSigning`, `*:*` and `requiresAuthorization`. Test in Task 8.
3. **Very deep or very long expressions** (10,000 nested parentheses, 1 MB of source). Expected: a typed error, with no stack overflow. Test in Task 2.
4. **A policy change between the AUTH decision and the shadow evaluation.** Expected: no false mismatch. Both engines use the rule array that the pipeline used for that event. Test in Task 12.
5. **A responsible process that is unknown, for a rule whose check list does not match the process.** Expected: the rule evaluates `process` and never reads `responsible`, so `null` has no effect. Test in Task 8.

---

### Task 1: Lexer

**Files:**
- Create: `Shared/CEL/CELToken.swift`, `Shared/CEL/CELLexer.swift`, `Shared/CEL/CELSourceLocation.swift`, `Shared/CEL/CELError.swift`
- Test: `Tests/CELLexerTests.swift`

**Interfaces:**
- Produces:
  - `struct CELSourceLocation: Equatable, Sendable { let offset: Int; let line: Int; let column: Int }`
  - `enum CELTokenKind: Equatable, Sendable` with cases `identifier(String)`, `stringLiteral(String)`, `intLiteral(Int64)`, `trueLiteral`, `falseLiteral`, `nullLiteral`, and one case for each operator and punctuation (`equal`, `notEqual`, `less`, `lessOrEqual`, `greater`, `greaterOrEqual`, `and`, `or`, `not`, `question`, `colon`, `dot`, `comma`, `leftParen`, `rightParen`, `leftBracket`, `rightBracket`, `inKeyword`, `end`)
  - `struct CELToken: Equatable, Sendable { let kind: CELTokenKind; let location: CELSourceLocation }`
  - `enum CELError: Error, Equatable, Sendable` with cases `sourceTooLong(limit: Int)`, `unexpectedCharacter(Character, CELSourceLocation)`, `unterminatedString(CELSourceLocation)`, `invalidEscape(CELSourceLocation)`, `integerOverflow(CELSourceLocation)`. Later tasks add cases.
  - `struct CELLexer { static let maximumSourceLength = 16_384; static func tokens(of source: String) -> Result<[CELToken], CELError> }`

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL lexer")
struct CELLexerTests {
    @Test("splits a comparison into identifier, dot, operator and string tokens")
    func splitsComparison() throws {
        let kinds = try CELLexer.tokens(of: #"process.team_id == "apple""#).get().map(\.kind)
        #expect(kinds == [.identifier("process"), .dot, .identifier("team_id"), .equal, .stringLiteral("apple"), .end])
    }
    @Test("decodes escapes in double- and single-quoted strings")      // \" \' \\ \n \t ë
    @Test("rejects source above the maximum length")                    // .sourceTooLong(limit: 16_384)
    @Test("reports line and column of an unexpected character")         // "a\n  #" → line 2, column 3
    @Test("rejects an unterminated string")
    @Test("rejects an integer above Int64.max")                         // .integerOverflow
    @Test("reads in, true, false and null as keywords")
}
```

- [ ] **Step 2: Run tests, expect FAIL** (`CELLexer` not defined). Run: `... -only-testing:clearancekitTests/CELLexerTests`
- [ ] **Step 3: Implement `CELLexer.tokens(of:)`.** Iterate `source.unicodeScalars` one time. Check the length before you scan. Only CEL escapes `\" \' \\ \n \r \t \uXXXX` are valid.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add lexer`

---

### Task 2: Parser

**Files:**
- Create: `Shared/CEL/CELSyntax.swift`, `Shared/CEL/CELParser.swift`
- Modify: `Shared/CEL/CELError.swift`
- Test: `Tests/CELParserTests.swift`

**Interfaces:**
- Consumes: `CELLexer`, `CELToken`, `CELError` (Task 1).
- Produces:
  - `indirect enum CELSyntax: Equatable, Sendable` with cases `literal(CELLiteral, CELSourceLocation)`, `identifier(String, CELSourceLocation)`, `select(CELSyntax, field: String, CELSourceLocation)`, `call(target: CELSyntax?, function: String, arguments: [CELSyntax], CELSourceLocation)`, `list([CELSyntax], CELSourceLocation)`, `unary(CELUnaryOperator, CELSyntax, CELSourceLocation)`, `binary(CELBinaryOperator, CELSyntax, CELSyntax, CELSourceLocation)`, `conditional(CELSyntax, CELSyntax, CELSyntax, CELSourceLocation)`
  - `enum CELLiteral: Equatable, Sendable { case bool(Bool), int(Int64), string(String), null }`
  - `enum CELUnaryOperator { case not, negate }`; `enum CELBinaryOperator { case equal, notEqual, less, lessOrEqual, greater, greaterOrEqual, and, or, in }`
  - `struct CELParser { static let maximumNestingDepth = 64; static func parse(_ source: String) -> Result<CELSyntax, CELError> }`
  - New `CELError` cases: `unexpectedToken(CELTokenKind, CELSourceLocation)`, `nestingTooDeep(limit: Int, CELSourceLocation)`

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL parser")
struct CELParserTests {
    @Test("binds && tighter than || and ?: lowest")   // a || b && c ? x : y → conditional(or(a, and(b, c)), x, y)
    @Test("parses a member call with a lambda macro") // process.ancestors.exists(a, a.path == "/x") → call(target: select(...), "exists", [identifier a, binary(...)])
    @Test("parses list literals and in")
    @Test("rejects nesting deeper than 64 levels")    // String(repeating: "(", count: 10_000) + "1" + ... → .nestingTooDeep(limit: 64, _)
    @Test("rejects a trailing token")
    @Test("parses unary not and negative integers")
}
```

- [ ] **Step 2: Run tests, expect FAIL.**
- [ ] **Step 3: Implement `CELParser.parse(_:)`** as a recursive-descent parser with CEL precedence: conditional < `||` < `&&` < relations (including `in`) < unary < member/call < primary. Every recursive call carries a depth counter. A call above `maximumNestingDepth` returns `.nestingTooDeep` before it recurses.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add parser with nesting limit`

---

### Task 3: Environment, type checker and IR

**Files:**
- Create: `Shared/CEL/CELType.swift`, `Shared/CEL/CELEnvironment.swift`, `Shared/CEL/CELIR.swift`, `Shared/CEL/CELTypeChecker.swift`
- Modify: `Shared/CEL/CELError.swift`
- Test: `Tests/CELTypeCheckerTests.swift`

**Interfaces:**
- Consumes: `CELSyntax` (Task 2).
- Produces:
  - `indirect enum CELType: Equatable, Sendable { case bool, int, string, null, decision, accessKind, process, ancestor, list(CELType), nullable(CELType) }`
  - `enum CELDecision: Equatable, Sendable { case allow, deny, requireAuthorization }`
  - `enum CELAccessKind: Equatable, Sendable { case read, write }`
  - `enum CELVariable: Int, CaseIterable, Sendable { case path, access, operation, process, responsible }`. The raw value is the slot number. `CELEnvironment.faaRule` maps names to slots and types: `path: string`, `access: accessKind`, `operation: string`, `process: process`, `responsible: nullable(process)`.
  - `enum CELProcessField: Int, Sendable { case path, teamID, signingID, signature, ancestors }`. Field names in source: `path`, `team_id`, `signing_id`, `signature`, `ancestors`. An ancestor has the same fields except `ancestors`.
  - `struct CELConstantPool: Sendable { var values: [CELValue]; var stringSets: [Set<String>] }` (`CELValue` is defined in Task 4. Define it here if the compiler needs it first.)
  - `indirect enum CELIR: Sendable` with cases `constant(index: Int)`, `loadVariable(CELVariable)`, `loadField(CELIR, CELProcessField)`, `loadAncestors(CELIR)`, `loadLoopVariable(slot: Int)`, `not(CELIR)`, `and(CELIR, CELIR)`, `or(CELIR, CELIR)`, `conditional(CELIR, CELIR, CELIR)`, `compare(CELComparison, CELIR, CELIR)`, `inStringSet(CELIR, setIndex: Int)`, `inList(CELIR, CELIR)`, `stringFunction(CELStringFunction, CELIR, CELIR?)`, `exists(list: CELIR, slot: Int, body: CELIR)`, `all(list: CELIR, slot: Int, body: CELIR)`, `isNull(CELIR)`
  - `struct CELTypedExpression: Sendable { let root: CELIR; let type: CELType; let constants: CELConstantPool; let loopSlotCount: Int }`
  - `struct CELTypeChecker { static func check(_ syntax: CELSyntax, in environment: CELEnvironment) -> Result<CELTypedExpression, CELError> }`
  - New `CELError` cases: `unknownIdentifier(String, CELSourceLocation)`, `unknownField(String, CELSourceLocation)`, `unknownFunction(String, CELSourceLocation)`, `typeMismatch(expected: CELType, found: CELType, CELSourceLocation)`, `unsupportedFeature(String, CELSourceLocation)`

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL type checker")
struct CELTypeCheckerTests {
    @Test("types a decision ternary as decision")             // process.team_id == "apple" ? ALLOW : DENY → .decision
    @Test("rejects a ternary whose branches differ in type")  // x ? ALLOW : "a" → .typeMismatch
    @Test("lowers a literal string list after in to a string set in the constant pool")
    @Test("lowers exists to a loop node with its own slot")
    @Test("types responsible as nullable and allows == null")
    @Test("rejects field access on a nullable process without a null check")  // see note below
    @Test("rejects matches, map and filter as unsupported")   // .unsupportedFeature("matches"), ...
    @Test("rejects an unknown field such as process.uid")
    @Test("resolves READ, WRITE, ALLOW, DENY and REQUIRE_AUTHORIZATION as constants")
}
```

Note on `nullable`: field access on `responsible` type-checks only inside the branch of a conditional whose condition is `responsible == null` (false branch) or `responsible != null` (true branch). In any other position, the check returns `.typeMismatch(expected: .process, found: .nullable(.process), _)`. This is a flow-sensitive narrowing on one variable only. The translator output in Task 8 has this shape.

- [ ] **Step 2: Run tests, expect FAIL.**
- [ ] **Step 3: Implement `CELTypeChecker.check(_:in:)`.** Resolve every name to a `CELVariable` slot or a constant. Fold the literal list on the right side of `in` into `stringSets` when all its items are string literals. Otherwise emit `inList`. Each `exists` and `all` gets the next free loop slot.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add type checker lowering to typed IR`

---

### Task 4: Values, evaluation context and tree interpreter

**Files:**
- Create: `Shared/CEL/CELValue.swift`, `Shared/CEL/CELEvaluationContext.swift`, `Shared/CEL/CELCompiledExpression.swift`, `Shared/CEL/CELTreeInterpreter.swift`
- Modify: `Shared/CEL/CELError.swift`
- Test: `Tests/CELTreeInterpreterTests.swift`

**Interfaces:**
- Consumes: `CELTypedExpression`, `CELIR` (Task 3).
- Produces:
  - `enum CELValue: Sendable` with cases `bool(Bool)`, `int(Int64)`, `string(String)`, `null`, `decision(CELDecision)`, `accessKind(CELAccessKind)`, `process(CELProcessReference)`, `ancestor(index: Int, owner: CELProcessReference)`, `ancestorList(CELProcessReference)`, `list([CELValue])`. There is no `Any` and no existential.
  - `enum CELProcessReference: Sendable { case process, responsible }`
  - `struct CELProcessFacts: Sendable { let path: String; let teamID: String; let signingID: String }`
  - `final class CELEvaluationContext` with `init(path: String, access: CELAccessKind, operation: String, process: CELProcessFacts, processAncestors: @escaping () -> [CELProcessFacts], responsible: CELProcessFacts?, responsibleAncestors: @escaping () -> [CELProcessFacts])`. Each ancestry closure runs at most one time for each context, on first read.
  - `protocol CELCompiledExpression: Sendable { var resultType: CELType { get }; func evaluate(_ context: CELEvaluationContext) -> Result<CELValue, CELError> }`
  - `struct CELTreeInterpreter: CELCompiledExpression { init(_ expression: CELTypedExpression) }`
  - New `CELError` case: `evaluationFailed(String)`

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL tree interpreter")
struct CELTreeInterpreterTests {
    @Test("returns ALLOW when the signature is in the literal set")
    @Test("false && error is false, and error && false is also false")   // CEL commutative error rule
    @Test("true || error is true, and error || true is also true")
    @Test("reads ancestry zero times when the taken branch does not read ancestors")
    @Test("reads ancestry one time when exists runs over two ancestors")  // FakeAncestryProvider counts calls → 1
    @Test("exists returns true on the first match and stops")
    @Test("all over an empty ancestor list is true")
    @Test("signature field is team_id + ':' + signing_id")
}
```

`FakeAncestryProvider` is a private final class in the test file with `var callCount` and `func ancestors() -> [CELProcessFacts]`.

- [ ] **Step 2: Run tests, expect FAIL.**
- [ ] **Step 3: Implement `CELTreeInterpreter.evaluate(_:)`.** Use one `switch` over `CELIR`. Keep loop variables in a fixed-size array of `loopSlotCount` entries. For `and` and `or`, evaluate both sides only when the first side is an error, so that the commutative error rule holds.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add tree interpreter behind CELCompiledExpression`

---

### Task 5: Static analysis, cost model and compiler

**Files:**
- Create: `Shared/CEL/CELAnalysis.swift`, `Shared/CEL/CELCostModel.swift`, `Shared/CEL/CELCompiler.swift`
- Modify: `Shared/CEL/CELError.swift`
- Test: `Tests/CELAnalysisTests.swift`, `Tests/CELCostModelTests.swift`, `Tests/CELCompilerTests.swift`

**Interfaces:**
- Consumes: Tasks 1–4.
- Produces:
  - `struct CELAnalysis: Equatable, Sendable { let variablesRead: Set<CELVariable>; let readsProcessAncestors: Bool; let readsResponsibleAncestors: Bool; init(_ expression: CELTypedExpression) }`
  - `struct CELCost: Equatable, Sendable { let fixed: Int; let perAncestor: Int }`, with `CELCostModel.cost(of: CELTypedExpression) -> CELCost`
  - `struct CELCostLimit: Sendable { let fixed: Int; let perAncestor: Int; static let faaRule: CELCostLimit }`. Start values: `fixed: 10_000`, `perAncestor: 1_000`. Task 9 checks these values against the benchmark.
  - `struct CELCompiledProgram: Sendable { let expression: any CELCompiledExpression; let analysis: CELAnalysis; let cost: CELCost; let source: String }`
  - `struct CELCompiler { static func compile(_ source: String, expecting type: CELType, in environment: CELEnvironment = .faaRule, limit: CELCostLimit = .faaRule) -> Result<CELCompiledProgram, CELError> }`
  - New `CELError` cases: `costLimitExceeded(CELCost, CELCostLimit)`, `wrongResultType(expected: CELType, found: CELType)`

- [ ] **Step 1: Write failing tests**

```swift
@Test("analysis reports responsible ancestors only when read")
@Test("cost of a loop over ancestors is the body cost per ancestor")
@Test("cost of a string-set membership test is constant")
@Test("compiler rejects an expression above the cost limit")
@Test("compiler rejects a boolean expression where a decision is expected")
@Test("compiler keeps the source text in the program")
```

- [ ] **Step 2: Run tests, expect FAIL.**
- [ ] **Step 3: Implement.** The cost of a node is 1 plus the cost of its children. A `conditional` costs the condition plus the higher of its two branches. A loop over `ancestors` adds its body cost to `perAncestor`. String functions cost the same as one node, because their length cost is bounded by the input path length, which the cost model does not track.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add analysis, cost model and compiler`

---

### Task 6: Conformance and fuzz suites

**Files:**
- Test: `Tests/CELConformanceTests.swift`, `Tests/CELFuzzTests.swift`

**Interfaces:**
- Consumes: `CELCompiler` (Task 5), `CELEvaluationContext` (Task 4).

- [ ] **Step 1: Write the conformance tests.** Use a parameterized `@Test(arguments:)` table of `(source, expected CELValue or CELError kind)` for the subset. Rewrite each case from the public CEL language definition sections on: operator precedence, `&&`/`||` error rules, `?:`, `in` on lists, string functions, `exists`/`all`, `null` equality, and integer comparison. Do not copy test code from cel-spec. Each case must run through `CELCompiler.compile` and `evaluate`.
- [ ] **Step 2: Write the fuzz test.** Use a seeded generator (`SystemRandomNumberGenerator` is not seedable, so write a small `struct SplitMix64: RandomNumberGenerator`). Generate 20,000 inputs: random token sequences from the grammar, random bytes, and mutations of valid rules (delete, duplicate or swap a token). Expected result for every input: `CELCompiler.compile` returns a value, with no crash. The test checks that any `.success` program has a cost within `CELCostLimit.faaRule`.
- [ ] **Step 3: Run both suites.** Expect PASS. Fix any engine failure in the task that owns the code, with a regression test there.
- [ ] **Step 4: Commit** `test(cel): add conformance and fuzz suites`

---

### Task 7: CEL rule and policy

**Files:**
- Create: `Shared/CEL/CELRule.swift`, `Shared/CEL/CELPolicy.swift`
- Test: `Tests/CELPolicyTests.swift`

**Interfaces:**
- Consumes: `CELCompiledProgram`, `CELEvaluationContext`; and from `Shared/FAAPolicy.swift`: `pathIsProtected`, `pathContainsProtectedPaths`, `DoubleStarParentMatching`, `OperationReach`, `RuleSource`.
- Produces:
  - `struct CELRule: Sendable { let id: UUID; let source: RuleSource; let appliesPath: String; let doubleStarParentMatching: DoubleStarParentMatching; let appliesCondition: CELCompiledProgram?; let evaluation: CELCompiledProgram; let authorizationSessionDuration: TimeInterval }`
  - `enum CELPolicyDecision: Equatable, Sendable { case noRuleApplies; case decided(CELDecision, ruleID: UUID); case failed(CELError, ruleID: UUID) }`
  - `struct CELPolicyRequest { let path: String; let secondaryPath: String?; let reach: OperationReach; let access: CELAccessKind; let operation: String; let process: CELProcessFacts; let responsible: CELProcessFacts?; let processAncestors: () -> [CELProcessFacts]; let responsibleAncestors: () -> [CELProcessFacts] }`
  - `struct CELPolicy: Sendable { let rules: [CELRule]; func decide(_ request: CELPolicyRequest) -> CELPolicyDecision }`

- [ ] **Step 1: Write failing tests**

```swift
@Suite("CEL policy")
struct CELPolicyTests {
    @Test("the more specific path rule wins")
    @Test("on equal specificity a rule with an applies condition comes first, then source order")
    @Test("a false applies condition passes to the next rule")
    @Test("no matching path gives noRuleApplies")
    @Test("a secondary path uses the more restrictive decision")        // DENY beats REQUIRE_AUTHORIZATION beats ALLOW
    @Test("subtree reach evaluates rules beneath the path with access WRITE")
    @Test("an evaluation error gives failed with the rule ID")
}
```

- [ ] **Step 2: Run tests, expect FAIL.**
- [ ] **Step 3: Implement `CELPolicy.decide(_:)`.** Copy the structure of `checkFAAPolicy(rules:path:secondaryPath:reach:subject:accessKind:)` in `Shared/FAAPolicy.swift:731` and the functions it calls. Specificity is the same component count as `pathSpecificity`. The tie-break "has an applies condition" replaces `enforceOnWriteOnly`. The decision order for "more restrictive" is: `failed` > `deny` > `requireAuthorization` > `allow` > `noRuleApplies`. One `CELEvaluationContext` is shared by all rules in one `decide` call, so ancestry is read at most one time for each call.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Commit** `feat(cel): add CEL rule selection mirroring checkFAAPolicy`

---

### Task 8: Translator from FAARule to CEL, with equivalence tests

**Files:**
- Create: `Shared/CEL/FAARuleTranslator.swift`
- Test: `Tests/FAARuleTranslatorTests.swift`, `Tests/FAARuleTranslationEquivalenceTests.swift`

**Interfaces:**
- Consumes: `FAARule`, `ProcessSignature`, `faaPolicy`, `checkFAAPolicy(rules:path:secondaryPath:reach:subject:accessKind:)`; `CELCompiler`, `CELRule`, `CELPolicy`.
- Produces:
  - `struct FAARuleTranslation: Equatable, Sendable { let ruleID: UUID; let appliesCondition: String?; let evaluation: String }`
  - `enum FAARuleTranslator { static func translate(_ rule: FAARule) -> FAARuleTranslation; static func compile(_ rule: FAARule) -> Result<CELRule, CELError> }`
  - `enum CELStringLiteral { static func quoted(_ text: String) -> String }`

- [ ] **Step 1: Write failing translator tests**

```swift
@Test("enforceOnWriteOnly becomes access == WRITE")
@Test("pam.d rule translates to the source in the design doc")    // compare with the exact text in the spec's example, with the full default check list
@Test("X:* becomes team_id test, *:Y becomes signing_id test, *:* becomes true")
@Test("a rule with no ancestor criteria never reads ancestors")   // CELAnalysis.readsProcessAncestors == false
@Test("criteria order follows decision(for:identifiedSubject:)")
@Test("quoted escapes quotes, backslashes and non-ASCII so the literal round-trips")  // Review Focus 1
@Test("every translated built-in rule compiles")                  // faaPolicy.map(FAARuleTranslator.compile) all .success
```

- [ ] **Step 2: Run tests, expect FAIL.**
- [ ] **Step 3: Implement `FAARuleTranslator.translate(_:)`** with the eight steps and the process-selection shape in the spec, section "Translator". Emit `<p>` as `process` or `responsible`. Leave out each step whose list is empty or whose flag is false. Emit a literal `in [...]` list for signatures with no wildcard, and `||`-joined field tests for signatures with a wildcard.
- [ ] **Step 4: Run tests, expect PASS.**
- [ ] **Step 5: Write the equivalence test.** For a rule set made of `faaPolicy` plus one hand-built rule for each `FAARule` field (`allowedProcessPaths`, `allowedSignatures` with and without wildcards, `allowedAncestorProcessPaths`, `allowedAncestorSignatures`, `enforceOnWriteOnly`, `requireValidSigning`, `authorizedSignatures`, `requiresAuthorization`, custom `responsibleProcessChecks`, `doubleStarParentMatching` both values), generate subjects from the cross product of:
  - process: matching signature, non-matching signature, WebKit helper, no signature (`team_id ""`, `signing_id ""`) (Review Focus 2)
  - responsible: matching, non-matching, unknown (Review Focus 5)
  - ancestors: none, one matching, one non-matching
  - access: read, write
  - reach: single path, subtree, with and without secondary path

  For each one, expect `CELPolicy.decide` to give the same decision kind and rule ID as `checkFAAPolicy`. Map `PolicyDecision.allowed` → `.allow`, `.denied` → `.deny`, `.requiresAuthorization` → `.requireAuthorization`, `.noRuleApplies` → `.noRuleApplies`.

  Presets in `clearancekit/Configure/AppProtections/Presets/` are excluded from the test target, so this test does not cover them. Shadow mode covers presets on real machines.
- [ ] **Step 6: Run, expect PASS.** A failure is a translator or policy bug: fix it in Task 7 or 8 code with a named regression test.
- [ ] **Step 7: Commit** `feat(cel): translate FAARule to CEL with equivalence tests`

---

### Task 9: Benchmark

**Files:**
- Test: `Tests/CELBenchmarkTests.swift`

- [ ] **Step 1: Write the benchmark** as a `@Test` tagged `.benchmark` (add `extension Tag { @Tag static var benchmark: Self }` in the file). It compiles every translated `faaPolicy` rule and the hand-built rules from Task 8, builds 10,000 generated requests, and times `CELPolicy.decide` for each request with `ContinuousClock`. It prints the evaluations per second, the mean and the p99.
- [ ] **Step 2: Run in Release:** `xcodebuild test -scheme clearancekitTests -configuration Release -destination 'platform=macOS' -only-testing:clearancekitTests/CELBenchmarkTests`. Record the numbers in a comment on #201.
- [ ] **Step 3:** If mean > 2 µs or p99 > 10 µs, report it at the top of the task report with the measured numbers. Do not change the engine design in this plan (spec: "On a miss"). Check the `CELCostLimit.faaRule` start values against the cost of the largest translated rule, and change them if the largest rule is within 2× of the limit.
- [ ] **Step 4: Commit** `test(cel): add evaluation benchmark`

---

### Task 10: Shadow-mode feature flag

> **As built:** no migration. Migration 016 was dropped, because an insert into the signed `feature_flags` table with no re-sign reset the user flags on upgrade. The repository reads a missing row as `false`. `setCELShadowModeEnabled(_:)` updates the row, or appends it when it is missing, and `saveFeatureFlags` signs the table. `DatabaseMigrations.swift` does not change. The final review added a same-build gate: `XPCClient.setCELShadowModeEnabled(_:)` sends nothing unless `serviceBuildCompatibility == .sameBuild`, and throws `PolicyServiceError.serviceBuildNotConfirmed` otherwise.

**Files:**
- Modify: `Shared/FeatureFlag.swift`, `opfilter/Policy/PolicyRepository.swift`, `Shared/XPCProtocol.swift`, `opfilter/XPC/XPCServer.swift`, `clearancekit/App/XPCClient.swift`
- Test: `Tests/DatabaseTests.swift`, `Tests/PolicyRepositoryTests.swift` (missing row reads false, setter), `Tests/XPCClientCELShadowModeGateTests.swift` (same-build gate)

**Interfaces:**
- Produces: `FeatureFlagID.celShadowModeEnabled` (UUID from `uuidgen`), `PolicyRepository.celShadowModeEnabled: Bool`, `PolicyRepository.setCELShadowModeEnabled(_:)`, `ServiceProtocol.setCELShadowModeEnabled(_:withReply:)`, `ClientProtocol.celShadowModeEnabledUpdated(_:)`, `XPCClient.celShadowModeEnabled: Bool` (published).

- [ ] **Step 1: Write failing tests** with the same shape as the existing `bundleProtectionEnabled` tests: migration 016 seeds `cel_shadow_mode_enabled` with `enabled = 0`, the repository reads it as `false`, and the setter writes and returns the new value.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement**, following every `bundleProtectionEnabled` site listed by `grep -rn bundleProtectionEnabled opfilter clearancekit Shared`. The default is `false`, not `true`. The migration is `Migration(version: 16, name: "Seed cel_shadow_mode_enabled feature flag", up: migration016SeedCELShadowModeFlag)`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add CEL shadow mode feature flag`

---

### Task 11: Shadow records, ring buffer and counters

> **As built:** the counters are in `CELShadowMetrics` (`opfilter/Filter/CELShadowMetrics.swift`), owned by `CELShadowEvaluator`. `PipelineMetrics` does not change. The metrics sampler in `main.swift` merges the counters into `PipelineMetricsSnapshot`. The decision kinds and compile stages are enums in `Shared/CELShadowDecisionKind.swift`. The records encode them as raw strings and expose them as typed properties. `CELShadowCompileStage` is `parse`, `typeCheck` or `costLimit`. `celEvaluationSource` is `String?`: a rule that failed to compile has no source. Sources are truncated to `CELShadowMismatch.maximumSourceLength` (4,096 Unicode scalars) plus `CELShadowMismatch.sourceTruncationMarker`.

**Files:**
- Create: `Shared/CELShadowMismatch.swift`, `Shared/CELShadowCompileFailure.swift`, `Shared/CELShadowDecisionKind.swift`, `opfilter/Filter/CELShadowMismatchBuffer.swift`, `opfilter/Filter/CELShadowMetrics.swift`
- Modify: `Shared/PipelineMetricsSnapshot.swift`, `opfilter/XPC/XPCServer.swift`, `opfilter/main.swift`
- Test: `Tests/CELShadowMismatchCodingTests.swift`, `Tests/CELShadowMismatchBufferTests.swift`, `Tests/PipelineMetricsSnapshotCodingTests.swift`

**Interfaces:**
- Produces:
  - `final class CELShadowMismatch: NSObject, NSSecureCoding, @unchecked Sendable` with the fields in the spec, section "Mismatch record". Decision kinds are strings for display: `allowed`, `denied`, `requiresAuthorization`, `noRuleApplies`, `error`. It also has `celError: String?`, `celAppliesSource: String?` and `celEvaluationSource: String`.
  - `final class CELShadowCompileFailure: NSObject, NSSecureCoding, @unchecked Sendable { ruleID: UUID; rulePath: String; stage: String; errorText: String }`. `stage` is one of `translation`, `typeCheck`, `costLimit`.
  - `final class CELShadowMismatchBuffer: @unchecked Sendable { init(capacity: Int = 500); func append(_ mismatch: CELShadowMismatch); func snapshot() -> [CELShadowMismatch] }`. It uses `OSAllocatedUnfairLock`. `snapshot()` returns the oldest first.
  - `PipelineMetrics` and `PipelineMetricsSnapshot` new fields: `shadowEvaluatedCount`, `shadowMismatchCount`, `shadowErrorCount`, `shadowDropCount`, `shadowCompileFailureCount`, `shadowEvaluationNanoseconds` (all `UInt64`).

- [ ] **Step 1: Write failing tests:** secure-coding round trip for both record types, a snapshot round trip with the new fields, and a buffer that keeps the newest 500 after 501 appends, in order.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** For `PipelineMetricsSnapshot.init?(coder:)`, decode the new fields only when present (`coder.containsValue(forKey:)`), because the app and opfilter can be different builds for a short time.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: add CEL shadow mismatch records, buffer and counters`

---

### Task 12: Shadow evaluator

> **As built:** the signatures below are as built:
> - `struct CELShadowSubmission: @unchecked Sendable { let event: FileAuthEvent; let rules: [FAARule] }`. The responsible identity comes from the event.
> - `init(processTree: ProcessTreeProtocol, enabledProvider: @escaping @Sendable () -> Bool, buffer: CELShadowMismatchBuffer, onMismatch: @escaping @Sendable (CELShadowMismatch) -> Void, onCompileFailures: @escaping @Sendable ([CELShadowCompileFailure]) -> Void, compileRule: @escaping @Sendable (FAARule) -> Result<CELRule, CELError> = FAARuleTranslator.compile, queueCapacity: Int = CELShadowEvaluator.defaultQueueCapacity, queue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.cel-shadow", qos: .utility))`. There is no `recordMetrics` closure.
> - Also: `func policyChanged(_ rules: [FAARule])` (compile and report at policy load), `func shadowMetrics() -> CELShadowMetrics`, `func waitForPendingWork()` (test drain).
> - The compile cache keeps the two most recent rule arrays, each with its compiled `CELPolicy`, its compile failures and its truncated CEL sources.
> - The evaluator runs `classifyPaths` on its own queue and skips a submission whose classification is `.noRuleApplies`, with no evaluation count.
> - The log subsystem is `uk.craigbass.clearancekit.opfilter`, category `cel-shadow`.
> - `PolicySubjectFactory` (`opfilter/Filter/PolicySubjectFactory.swift`) builds the `PolicySubject` for the pipeline and the evaluator.

**Files:**
- Create: `opfilter/Filter/CELEventBinding.swift`, `opfilter/Filter/CELShadowEvaluator.swift`, `opfilter/Filter/PolicySubjectFactory.swift`
- Modify: `opfilter/Filter/FileAuthPipeline.swift` (uses `PolicySubjectFactory`)
- Test: `Tests/CELShadowEvaluatorTests.swift`

**Interfaces:**
- Consumes: `FAARuleTranslator`, `CELPolicy`, `checkFAAPolicy(rules:path:secondaryPath:reach:subject:accessKind:)`, `CELShadowMismatchBuffer`, `BoundedQueue`, `ProcessTreeProtocol`, `FileAuthEvent`, `ProcessIdentity`.
- Produces:
  - `struct CELShadowSubmission: Sendable { let event: FileAuthEvent; let rules: [FAARule]; let responsibleIdentity: ProcessIdentity? }`
  - `final class CELShadowEvaluator: @unchecked Sendable` with:
    - `init(processTree: ProcessTreeProtocol, enabledProvider: @escaping @Sendable () -> Bool, buffer: CELShadowMismatchBuffer, recordMetrics: @escaping @Sendable ((inout PipelineMetrics) -> Void) -> Void, onMismatch: @escaping @Sendable (CELShadowMismatch) -> Void, onCompileFailures: @escaping @Sendable ([CELShadowCompileFailure]) -> Void, queueCapacity: Int = 256, queue: DispatchQueue = DispatchQueue(label: "uk.craigbass.clearancekit.cel-shadow", qos: .background))`
    - `func submit(_ submission: CELShadowSubmission)`. This is non-blocking. When the flag is off it returns at once. When the queue is full it counts a drop and returns.
    - `func compileFailures() -> [CELShadowCompileFailure]`
  - `enum CELEventBinding { static func request(for event: FileAuthEvent, ...) -> CELPolicyRequest }`

- [ ] **Step 1: Write failing tests** with `FakeProcessTree` and a synchronous test queue:
  - `"a matching decision writes no mismatch and counts one evaluation"`
  - `"a different decision writes one mismatch to the buffer and calls onMismatch"`
  - `"a CEL evaluation error counts as a mismatch of kind error"`
  - `"flag off means no evaluation and no ancestry read"`
  - `"a full queue drops the submission and counts the drop"`
  - `"a rule that fails to compile is reported once per rule array and is left out of the CEL policy"`
  - `"both engines use the rules carried in the submission, not the current rules"` (Review Focus 4: submit with rule array A, then compile array B, expect no mismatch for the A event)
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Cache the compiled `CELPolicy` by the identity of the rule array contents: keep the last `[FAARule]` and its `CELPolicy`, and recompile when `rules != lastRules`. On the shadow queue, read the process ancestors and the responsible ancestors from `ProcessTree` one time. Build a `PolicySubject` for `checkFAAPolicy` and lazy closures over the same arrays for `CELPolicy`. Time `CELPolicy.decide` with `ContinuousClock`, and add the time to `shadowEvaluationNanoseconds`. For a mismatch, write one `os_log` line in `uk.craigbass.clearancekit` / `cel-shadow` with the fields from the spec, with path privacy `.private(mask: .hash)`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(opfilter): add CEL shadow evaluator`

---

### Task 13: Pipeline wiring

> **As built:** `FileAuthPipeline.init` takes `shadowEnabled: @escaping @Sendable () -> Bool` and `shadowSubmit: @escaping @Sendable (CELShadowSubmission) -> Void`, both with no default. With the flag off, the pipeline does no shadow work. With the flag on, the pipeline submits after `respond`, or after the hand-off to the authorization handler, not before. Submission points: the global-allow branch, the hot-path rule branch and the slow path. The pipeline does not classify paths for the shadow: `CELShadowEvaluator` filters `.noRuleApplies` on its own queue. `FileAuthPipeline.stop()` lets tests release the loop threads. `main.swift` wires `shadowEnabled: { policyRepository.celShadowModeEnabled }` and `shadowSubmit: { celShadowEvaluator.submit($0) }`. `XPCServer` calls `CELShadowEvaluator.policyChanged(_:)` in `applyPolicyToFilter()` and when the flag changes.

**Files:**
- Modify: `opfilter/Filter/FileAuthPipeline.swift`, `opfilter/main.swift`, `opfilter/XPC/XPCServer.swift`
- Test: `Tests/FileAuthPipelineTests.swift`, `Tests/FileAuthPipelineAuthorizationTests.swift`, `Tests/FAAFilterInteractorTests.swift`

**Interfaces:**
- Consumes: `CELShadowEvaluator.submit(_:)` (Task 12).
- Produces: a new `FileAuthPipeline.init` parameter `shadowSubmit: @escaping @Sendable (CELShadowSubmission) -> Void`. It has no default value (AR rule: no defaults for adapter parameters).

- [ ] **Step 1: Write failing tests** in `FileAuthPipelineTests` with a `FakeShadowSink` that records submissions:
  - `"a hot-path rule event submits to shadow after respond"`
  - `"a slow-path rule event submits to shadow after respond"`
  - `"a requiresAuthorization event submits to shadow before the authorization handler runs"`
  - `"a noRuleApplies event does not submit"`
  - `"a dropped event does not submit"`
  - `"a globally allowed event whose path matches a rule submits"`
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Submit with the `rules` array that the pipeline used for that event. On the hot path and the slow path, submit right after the decision is computed. That point is before `handleDecisionWithAuthorization`, so Touch ID rules are covered. `submit` only enqueues, so the cost before `respond` is one lock and one array append. Wire `CELShadowEvaluator` in `main.swift` with `enabledProvider: { policyRepository.celShadowModeEnabled }`.
- [ ] **Step 4: Run, expect PASS.** Also run the full `FileAuthPipelineTests` and `FileAuthPipelineAuthorizationTests` suites.
- [ ] **Step 5: Commit** `feat(opfilter): submit rule events to CEL shadow mode`

---

### Task 14: XPC mismatch stream

**Files:**
- Create: `opfilter/XPC/CELShadowMismatchBroadcaster.swift`
- Modify: `Shared/XPCProtocol.swift`, `opfilter/XPC/XPCServer.swift`, `opfilter/main.swift`, `clearancekit/App/XPCClient.swift`, `clearancekit/App/XPCPushReceivers.swift`, `clearancekit/App/NavigationState.swift`
- Test: `Tests/CELShadowMismatchBroadcasterTests.swift`, `Tests/XPCClientTests.swift` (resume)

**Interfaces:**
- Produces:
  - `ServiceProtocol.beginCELShadowStream(withReply reply: @escaping (CELShadowStreamState) -> Void)` and `endCELShadowStream(withReply: @escaping (Bool) -> Void)`
  - `final class CELShadowStreamState: NSObject, NSSecureCoding { mismatches: [CELShadowMismatch]; compileFailures: [CELShadowCompileFailure] }`
  - `ClientProtocol.celShadowMismatchRecorded(_ mismatch: CELShadowMismatch)` and `celShadowCompileFailuresUpdated(_ failures: [CELShadowCompileFailure])`
  - `NavigationState.isCELShadowScreenActive: Bool` and `SidebarItem.celShadow`
  - `XPCClient.celShadowMismatches: [CELShadowMismatch]` and `celShadowCompileFailures: [CELShadowCompileFailure]` (published)

- [ ] **Step 1: Write failing tests:** the broadcaster sends only to subscribed clients, removes a client on end and on disconnect, and replays state on begin. The `XPCClient` resumes the stream on reconnect when `isCELShadowScreenActive` is true. The app does not call the new selectors when the opfilter build is not the app build (ADR-A11). Use the same seams as the metrics stream tests.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with the same shape as `MetricsBroadcaster` and `beginMetricsEventStream`. Add the new classes to the `NSXPCInterface` allowed-class sets for both directions.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat: stream CEL shadow mismatches over XPC`

---

### Task 15: Differences screen and flag toggle

**Files:**
- Create: `clearancekit/Monitor/CELShadow/CELShadowView.swift`, `clearancekit/Monitor/CELShadow/CELShadowMismatchGrouping.swift`
- Modify: `clearancekit/App/ContentView.swift`, the advanced settings view that holds the `advancedModeEnabled` toggle, `clearancekit.xcodeproj/project.xcproj` (test exclusion for `CELShadowView.swift`)
- Test: `Tests/CELShadowMismatchGroupingTests.swift`

**Interfaces:**
- Consumes: `XPCClient.celShadowMismatches`, `celShadowCompileFailures`, `celShadowModeEnabled`, the metrics snapshot shadow counters.
- Produces: `struct CELShadowRuleGroup: Identifiable { let ruleID: UUID; let rulePath: String; let mismatches: [CELShadowMismatch] }` and `enum CELShadowMismatchGrouping { static func groups(_ mismatches: [CELShadowMismatch]) -> [CELShadowRuleGroup] }`. Groups are ordered by mismatch count, highest first, then by rule path.

- [ ] **Step 1: Write failing grouping tests:** group by rule ID, order by count then path, newest mismatch first inside a group.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement the grouping**, then the view, with the content in the spec section "Screen":
  - The sidebar item shows only when `celShadowModeEnabled` is true.
  - The screen starts the stream on appear and ends it on disappear.
  - Top: the counters and the mean evaluation time (`shadowEvaluationNanoseconds / shadowEvaluatedCount`).
  - A list of compile failures.
  - Mismatch groups. The detail view shows both decisions, the event facts, the CEL source and the original `FAARule` fields. Find the rule by UUID in `XPCClient` rules.
  - Add the toggle next to the advanced-mode toggle. UI copy is product copy.
- [ ] **Step 4: Run grouping tests, expect PASS.** Build the app: `xcodebuild build -scheme clearancekit -destination 'platform=macOS'`, expect `BUILD SUCCEEDED`.
- [ ] **Step 5: Manual check (owner).** Turn the flag on, open a file under a protected path, and check that the counters move. Then add a user rule that the translator turns into a different decision on purpose (for example a hand-changed test build), and check that the mismatch shows in the list.
- [ ] **Step 6: Commit** `feat(app): add CEL shadow differences screen`
