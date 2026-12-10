# ClearanceKit — Architecture Rules

These rules adapt [DecentWebArchitecture](https://github.com/paulmorrishill/DecentWebArchitecture)
to a native macOS app. `CLAUDE.md` makes every rule in this file mandatory. Each rule has an
ID (`AR-nn`), the source section in DecentWebArchitecture (`DWA NN §x`), and a check that a
reviewer can run.

Where a rule here and `CLAUDE.md` disagree, `CLAUDE.md` wins.

## Vocabulary

DecentWebArchitecture describes a web app. This table maps its terms to ClearanceKit.

| DecentWebArchitecture | ClearanceKit |
|---|---|
| domain | `Shared/` and the pure parts of `opfilter/Filter/` |
| use case | one interactor operation (`FAAFilterInteractor`, `JailFilterInteractor`, `PolicyRepository` operation) |
| endpoint | one `ServiceProtocol` method (`XPCProtocol.swift`) or one MCP tool (`clearancekit/MCP/`) |
| port | a Swift protocol that the consumer folder declares |
| repository | `PolicyDatabaseProtocol` and the other persistence protocols, with SQLite adapters in `opfilter/Database/` |
| entrypoint / composition root | `opfilter/main.swift`, the app entry in `clearancekit/App/` |
| verified caller identity | the XPC audit token, checked by `ConnectionValidator` |
| front end | SwiftUI views and view models in `clearancekit/` |

## What does not apply

These parts of DecentWebArchitecture have no analogue here. Do not add them.

- HTTP status codes, gateways, CORS, cookies, tokens, request IDs.
- Contract generation and generated clients. The compiler checks the `@objc` protocol in both binaries.
- Tenants, branches, data scoping by key prefix.
- Cloud infrastructure, IaC, serverless hosts, object storage, CDN, cost kill switch.
- Mobile apps, browser e2e suites, page objects, test IDs.
- A shared `tests/fakes/` folder. Fakes stay private and nested in the test file (`CLAUDE.md`).

---

## 1. Boundaries and dependencies

**AR-01 — The dependency rule has a guard test.** (DWA 01 §1, 12 §2.1)
`Shared/` and other domain code never import `EndpointSecurity`, `AppKit`, `SwiftUI`, `SQLite3` or `Network`. `os` is permitted for `OSAllocatedUnfairLock` only. `CommonCrypto` is permitted for pure hashing. `Shared/` also holds code that both binaries compile (`XPCProtocol.swift` wire types); that code is adapter code that lives in `Shared/` for target membership, not domain code. Code-signing calls (`SecCode*`, `SecStaticCode*`) and process-table calls (`proc_*`, `task_*`) are adapter code and do not go in domain files. A test reads the source files and fails on a banned import. Do not rely on review.
Check: a test in `Tests/` scans `Shared/*.swift` for the banned imports.

**AR-02 — No ambient non-determinism in domain or interactor code.** (DWA 01 §6, 04 §3.2, 11 §2.11)
Read the clock, the file system, the environment and the process table through an injected protocol or closure. `UUID()` for a new identifier is permitted. Tests use a fixed clock and fixed UUIDs.
This includes `static let` initialisers that read the file system once, and expiry logic in `opfilter/XPC/`. Scheduling with `DispatchQueue.asyncAfter` is not a clock read.
Check: `grep -nE 'Date\(\)|ContinuousClock\.now|FileManager\.default|ProcessInfo\.processInfo' Shared opfilter`. Each hit is in an adapter, not in logic under test.

**AR-03 — Explicit composition, one root per binary.** (DWA 01 §5, 07 §1)
Dependencies are `init` parameters. Only the composition root constructs adapters such as `Database` and `LiveEndpointSecurityAPI`. No service locator, no `static let shared` that an interactor or view model reads, and no static call to an adapter that touches the keychain or the file system (`PolicySigner.sign`, a global `static var store`). A production type does not give an adapter parameter a default value; a no-op default hides a missing wiring. Default values for pure value parameters are permitted.
Check: grep for adapter initialisers outside `opfilter/main.swift` and the app entry.

**AR-04 — A required collaborator is not optional.** (DWA 01 §5, 17 §3.3)
Do not declare a required dependency as `P?` and call it with `?.`. A `weak` delegate that can be `nil` logs or tests the `nil` case. Where a dependency cycle forces two-phase wiring (`configure` after `init`), a call before `configure` replies with a not-ready failure and logs; it never replies success.
Check: grep for `?.` on injected properties in the diff.

**AR-05 — Startup logs what composition selected.** (DWA 01 §5, 17 §3.4)
At start, opfilter and the app log the build ID, which managed configuration is present (names only), and which optional parts are on (MCP server, jail, feature flags).
Check: read the first `Logger` calls in `opfilter/main.swift` and the app entry.

**AR-06 — Ports use domain verbs and domain types.** (DWA 03 §2)
A protocol method names the intent (`removeRule`, not `update`). It takes and returns domain types, never SQLite statements or ES C structs. Not-found returns `nil`, not a throw. No generic `Repository<T>`. More than about eight methods means two protocols.
Exempt: the `@objc` XPC protocols (`ServiceProtocol`, `ClientProtocol`), because a split moves selectors across releases (AR-16); and seams inside one adapter (`EndpointSecurityAPI` carries `es_message_t`).
Check: read each new protocol in the diff.

**AR-07 — Do not build what nothing asks for.** (DWA 01 §12)
No protocol with one conformer and no test fake. No configuration option with one value. No abstraction "so we can swap it later".
Check: each new protocol has at least two conformers, or one conformer plus a fake in `Tests/`. Marker protocols with no members (phantom types such as `AllowlistMatchScope`) are exempt.

**AR-08 — One file, one purpose.** (DWA 01 §10)
State the purpose of each new file in one sentence. A file that needs "and" in that sentence is two files.

## 2. Operations and the XPC / MCP boundary

**AR-09 — One entry, one operation, one actor.** (DWA 01 §3, 04 §3.5)
Each `ServiceProtocol` method and each MCP tool calls one operation. The method body decodes, authorizes and calls. A mode flag, a `Bool` parameter that selects between two behaviours, or a `source` / `isMCP` parameter means split the operation. A `Bool` that is the new value of a setting (`setBundleProtectionEnabled(_:)`) is a value, not a mode, and is permitted.
Check: read each new or changed method in `XPCServer` and `MCPTools`.

**AR-10 — Declared failures are enum values.** (DWA 01 §7, 03 §3.1)
A failure the operation was written to produce is a case of an enum owned by that operation. It is not a `Bool`, not a thrown error and not a message string. Each distinct failure has its own case, named for the condition. No `unknown` case.
MCP tool results are text for an agent by protocol. The operation still returns an enum; the MCP adapter in the app maps it to text with an exhaustive `switch` that has no `default:`.
Check: new mutating XPC methods reply with an operation-specific enum, not `(Bool)`. No XPC reply carries a user-facing `String`.
Exception: the `ServiceProtocol` mutating methods that existed on 2026-12-05 keep their `(Bool)` reply. AR-16 does not allow a reply type to change in place, and the owner decided not to add a second set of methods. A `false` reply means "not applied"; the opfilter side logs the reason. This exception does not extend to new methods.

**AR-11 — Unexpected failures propagate to the boundary.** (DWA 01 §7, 17 §6)
Inside an operation, do not catch an unexpected error to return a default. The XPC or MCP boundary logs it and replies with no internal detail. Raw SQLite or Security error text does not cross XPC or reach an MCP result.
Check: no `catch { reply(false) }` and no `try? ... else { reply(false) }` without a log inside an operation. No `error.localizedDescription` of a caught root `Error` in a reply. A declared error case converted to text in the MCP adapter is permitted.

**AR-12 — The app owns all user text.** (DWA 03 §3.1.1, 09 §2.4)
opfilter emits enum cases and structured fields. The app maps each case to text with an exhaustive `switch` that has no `default:`. Never show a raw case name or `"\(error)"`.
Check: grep `Text("\\(error` and `default:` in switches over error enums.
Exception: the policy decision reason (`PolicyDecision` criteria text, sent as `FolderOpenEvent.decisionReason`) is English diagnostic text that opfilter writes and the app shows as is. It is also written to the audit log. The owner decided on 2026-12-05 to keep it as text. New user-facing text from opfilter is not covered by this exception.

**AR-13 — Caller identity comes only from verified data.** (DWA 03 §3.3, 07 §2, 18 §1)
Identity comes from the audit token through `ConnectionValidator`. No `ServiceProtocol` method takes a team ID, signing ID, PID or user as proof of who calls.
Check: grep `processIdentifier` in `opfilter/XPC/`. Authorization decisions use `auditToken`.

**AR-14 — Every entry has one authorization decision, tested both ways.** (DWA 04 §3.4, 07 §3, 18 §2)
`ConnectionValidator` decides per connection. Each `ServiceProtocol` selector also has an entry in one per-selector table (name it `ServiceAuthorizationPolicy`; `AuthorizationGate` is the Touch ID file-access session gate and is a different thing). The table states what each selector needs: a validated connection only, or user presence. A guard test lists all selectors and fails on a selector with no entry. Each gate has an allow test and a deny test. `XPCServer.swift` and `ConnectionValidator.swift` are not in the test target today, so the table lives in a file that the test target compiles.
Check: the guard test exists and enumerates the protocol from the Objective-C runtime, not from a hand-written list.

**AR-15 — Map domain types before they cross a boundary, and pin the wire form.** (DWA 01 §2, 04 §3.3, 25 §2)
Each type that crosses XPC or is persisted has a test that pins its exact encoded keys or bytes (pattern: `Canonical*EncodingTests`). Enums persist as strings, not ordinals. This applies to SQLite and to JSON. `NSSecureCoding` fields that already cross XPC as `Int` stay `Int` (AR-16); new ones use strings. All encoders for one purpose come from one factory.
Check: a new `Codable` / `NSSecureCoding` type in the diff has a pinning test.

**AR-16 — XPC and storage compatibility across versions.** (DWA 04 §7, 06 §8, 05 §5.1)
The app and opfilter can run different versions. Add fields; never change a field type in place; never rename or remove a selector or coder key in one release. New keys decode with absence handled. A compatibility default for an absent key is a named requirement for AR-17 when it has a comment and a test that decodes a payload without the key. This is the one place where compatibility code is required; the `CLAUDE.md` ban on shims applies inside one binary.
Check: the `XPCProtocol.swift` diff removes no selector. Changed `Codable` keys decode the old key too.

**AR-17 — Absent is not a default, and a decode failure is an error.** (DWA 25 §5, 25 §6.5)
No `?? default` in decoders unless a requirement names the default (AR-16). Use `decodeIfPresent`, never `(try? c.decode(...)) ?? default`, because the second form also hides a type mismatch. No `try?` on `JSONDecoder.decode` or `NSKeyedUnarchiver` in XPC, MCP or loader code. The type-probing `try?` inside a dynamic `JSONValue` decoder is permitted.
Check: grep `try? JSONDecoder` and `?? ` in `init(from:)`.

**AR-18 — Treat every external payload as untrusted.** (DWA 07 §4, 18 §4)
Managed-policy plists, imported policy documents and MCP JSON decode into typed models. Verify a signature, or a root-owned provenance for managed preferences, before any side effect. A second run with the same input changes nothing.
Check: each loader has a malformed-fixture test that asserts a reported error, not a silent empty policy.

**AR-19 — A stale or failed security load fails closed.** (DWA 18 §9)
A signature mismatch, epoch rollback, keychain read failure or failed policy load reports the failure to the GUI and the log. It never produces an empty or more permissive rule set. For a table that both protects and allows (an `FAARule` protects paths and allows processes), fail closed means: enforce the protected paths with empty allow criteria until the user resolves the issue. A suspect jail rule stays applied with no allowed path prefixes. A suspect disabled-baseline list counts as all baseline entries disabled. A keychain error other than `errSecItemNotFound` is a failure, never "no value".
Check: a test corrupts a stored signature and asserts the reported failure and the restrictive rule set.

## 3. MCP server

**AR-20 — The MCP server has no privilege of its own.** (DWA 27 §7)
Every MCP change goes through the same XPC path and gates as a GUI change. `clearancekit/MCP/` never opens the database or signs a policy.
Check: `grep -rn "Database\|PolicySigner\|sqlite3" clearancekit/MCP/` returns nothing.

**AR-21 — The tool list is a compiled-in allowlist pinned by one test.** (DWA 27 §2, 06 §9)
One test asserts the exact set of tool names in `tools/list` and that dispatch accepts no other name. A new tool needs a reviewed change to that test. Write the reason next to each high-risk capability kept out of MCP (global allowlist, jail, managed policy, authorization sessions).
Check: add a dummy tool name; the test fails. `MCPTools.swift` is not in the test target today: first move the tool-name list to a file that the test target compiles.

**AR-22 — MCP-only constraints are a named, tested list.** (DWA 27 §1)
Where MCP behaviour differs from GUI behaviour, name each difference and test it. The differences today: allow-risk acknowledgement by a parameter flag instead of a dialog; update and remove only on user rules; Touch ID at `initialize`. For the quiet list: a wildcard signature is refused; a request names exactly one target; `process_path` is absolute; a process that an entry already quiets is refused; remove only on user entries; an empty team ID in `signature` becomes the Apple team ID.
Check: `Tests/MCPOnlyConstraintsTests.swift`, `Tests/MCPAllowRiskGateTests.swift`, `Tests/MCPQuietListChangeTests.swift` and `Tests/MCPArgumentsTests.swift` cover each constraint.

**AR-23 — Cap MCP results and state the count.** (DWA 27 §3)
List tools return a bounded result with the total and the number left out. A caller-supplied `limit` is validated against a named range; a value outside it is a declared error, never a trap. No secret, signature material or key data in a result or error. The socket stays owner-only (`0600`).
Check: call `list_events` with a full buffer; the result is bounded and states the truncation.

## 4. Persistence

**AR-24 — Schema changes only through forward-only migrations.** (DWA 05 §5)
No `CREATE`, `ALTER` or `DROP` outside `DatabaseMigrations.swift`, except the `schema_migrations` bootstrap table. Never change what a released migration does; an edit that only makes it idempotent is permitted. Each migration and its `schema_migrations` row run in one transaction. A migration uses frozen SQL for its own schema version and never calls current adapter code (`saveUserRules`), because current code writes columns that a later migration adds. On a merge conflict, keep both migrations and renumber the later one.
Check: grep SQL DDL outside `opfilter/Database/DatabaseMigrations.swift`; grep `db.save` inside migrations.

**AR-25 — Bind every SQL value.** (DWA 05 §2.8, 18 §4)
Every caller value goes through `sqlite3_bind_*`. No string interpolation of a value inside SQL text. SQLite cannot bind identifiers: a table or column name comes from a closed enum, never from a caller.
Check: grep `"\\(` on lines with `SELECT|INSERT|UPDATE|DELETE` in `opfilter/Database/`.

**AR-26 — Adapters hold no business logic; writes are atomic.** (DWA 05 §2, 05 §3.2)
Row mappers are `private`. Each table is signed as a whole (canonical JSON of all rows plus the epoch), so the expected pattern is a whole-table signed replace and a whole-table verified load. A write to more than one table runs in one transaction. A signing failure rolls back the transaction; it never commits new rows with the old signature. Signature verification and the epoch ratchet belong in `opfilter/Policy/`, injected into `Database`, not called statically. One place opens the `sqlite3` handle.
Check: read each new `Database` method.

**AR-27 — Configuration comes through `init`.** (DWA 05 §2.1)
The database path, preference domains (`CFPreferencesCopyAppValue`, `UserDefaults`) and keychain item names are `init` parameters. Adapters do not hard-code paths or read preferences in method bodies.
Check: a test constructs `Database` with a temporary path.

**AR-28 — Persistence is tested against real SQLite.** (DWA 05 §7, 12 §1)
Each stored type has a round-trip test on a new temporary database. One test applies all migrations from an empty database, and one upgrades from the previous schema. DB tests assert no policy behaviour. Seed through the repository or signer, never raw `INSERT`, except an upgrade test, which writes rows in the old schema with raw SQL. This rule depends on AR-03 and AR-26: `Database.init` must take an injected signer and ratchet store, because the real ones need the System keychain and `xcodebuild test` does not run as root.
Check: grep `INSERT` in `Tests/` outside migration fixtures.

## 5. Errors, logging and silent failure

**AR-29 — No silent recovery.** (DWA 01 §8, 17 §2)
Each `catch` and each `try?` either rethrows or logs, or the `nil` is the designed outcome and the line says why. This extends the `CLAUDE.md` rule on root `Error` to `try?`.
Check: each `try?` in the diff.

**AR-30 — Check return codes and post-conditions.** (DWA 17 §2.1)
Do not discard the result of `es_respond_*`, `sqlite3_step`, `sqlite3_changes`, or an `OSStatus`. No `_ =` on these.
Check: grep these calls in the diff.

**AR-31 — No detached work that can fail unseen.** (DWA 04 §3.6, 17 §3.1)
A `Task {}` or `DispatchQueue.async` body that contains `try` has a `do/catch` that logs. Best-effort side effects (`EventBroadcaster`, `TTYNotifier`, `AuditLogger`) report their failures.
Check: each `Task {` in the diff.

**AR-32 — Verify invariants at the outermost layer.** (DWA 07 §4.3, 17 §3.5)
Every ES AUTH message gets exactly one response before its deadline, on every path, including early returns and errors in `ESInboundAdapter`. Every XPC reply block runs exactly once on every path.
Check: read each `return` and `throw` in the handler; a respond or reply call comes before it.

**AR-33 — One logging path with explicit privacy.** (DWA 17 §1, 17 §5, 18 §3)
Use `os.Logger` with the project subsystem and a category per site. No `print` or `NSLog`. User file paths, arguments, user names, ancestry and `error.localizedDescription` (an `NSError` text can hold a path) are not `privacy: .public`.
Check: `grep -rn 'print(\|NSLog(' opfilter clearancekit Shared`; review each `.public`.

**AR-34 — A failed read is shown as failed, never as empty.** (DWA 17 §9, 09 §6)
A view model that shows opfilter data has a state enum with loading, empty, loaded and failed cases. The app gets state by push, so loading means "no first broadcast since connect", and failed means "XPC disconnected, XPC error, or version mismatch". XPC disconnected is not "no rules". An XPC fetch never resumes with `[]` on a failure; it throws or returns a `Result`.
Check: the view switches over the state enum.

## 6. Performance and the ES hot path

**AR-35 — No per-item I/O in a loop.** (DWA 19 §2)
No database call or `SecStaticCode*` call inside a loop without a batch or a cache scoped to the event.
Check: read loops in the diff.

**AR-36 — Measure work added to the ES hot path.** (DWA 19 §8)
A change to `FileAuthPipeline` or `ESInboundAdapter` states a measured per-event cost. No log line, sort or unbounded allocation per allowed event.
Check: the PR body has the measured number.

**AR-37 — Every cache has a written invalidation rule and a test.** (DWA 19 §6)
`BundleCodesignCache`, the ES result cache, mute paths and allowlist state each name the trigger that clears them and test it.

**AR-38 — Bound every collection that grows with use.** (DWA 01 §11, 04 §3.7, 19 §1)
Event lists, process lists, tamper events and MCP list results are capped (`BoundedQueue`) or paged. Filter before limit. Tests for these use 1,000+ items.
Before a cap is added to a list, consumers that find new items by the change in `count` move to item IDs, because a capped count stops growing.
Check: no `.prefix(n)` before `.filter`; the cap is a named constant.

**AR-39 — Retries and re-arming timers have a cap and a backoff.** (DWA 19 §4, 22 §11)
XPC reconnect and every self-re-arming timer name a maximum and a growing delay. On exhaustion, show and log the failure.

**AR-40 — Push, do not poll, opfilter state.** (DWA 19 §5, 19 §7)
The app gets opfilter state from the XPC broadcast. A timer drives local state only. Broadcasts carry summaries; detail is fetched on request.

## 7. SwiftUI app

**AR-41 — Views do not call XPC.** (DWA 09 §2.2, 09 §9)
Views use a view model or store. View models take the service protocol through `init` so tests use a fake.
Check: no `XPCClient` reference in a `View`, and no `XPCClient.shared` outside the composition root.

**AR-42 — A write the user cannot see is a failed write.** (DWA 13 §6, 22 §9)
After add, update or remove (from the GUI or from MCP), the visible list shows the change from the opfilter broadcast. Stores do not append optimistically before opfilter confirms. A rejected or undelivered write is shown to the user; it is never only logged.
Check: the store test asserts the list is unchanged before the fake broadcast arrives, and contains the change after it.

**AR-43 — A control that sends a write is disabled while the write runs.** (DWA 09 §5)
`guard !isSaving` at the top of the handler, `defer { isSaving = false }`, and `.disabled(isSaving)`. The service port returns completion (`async throws`) so that `isSaving` covers the opfilter write, not only the Touch ID step.

## 8. Tests as evidence

**AR-44 — A test counts only after it has failed for the right reason.** (DWA 01 §9, 11 §4)
Break the code under test and watch the new test fail. Expected values are literals from the requirement, never a second copy of the logic. Assert exact values (`#expect(errors == [.signatureMismatch])`), not `contains`.

**AR-45 — Assert state, not calls.** (DWA 11 §2.4)
A fake records the side effect and the test asserts the captured verdict, row or event. A call-count assertion alone is not enough.

**AR-46 — Fakes enforce the real constraints and answer only for their key.** (DWA 05 §6, 11 §4, 11 §5.1)
A fake database rejects a duplicate UUID like SQLite does. A fake lookup uses its argument, so a wrong key fails a test. Where a fake omits a constraint, the test says so.

**AR-47 — Prove "never consulted" with a fake that fails.** (DWA 11 §5.2)
For a rule that must not need ancestry, pass an ancestry closure that calls `Issue.record`, or a closure that counts calls with an assertion that the count is `0`.

**AR-48 — Enumerated sets come from the source.** (DWA 11 §4)
Tests over all presets, all subscribed ES event types or all selectors iterate the source collection, not a hand-written list. Pin the source list once with literals (AR-44), then iterate the source everywhere else.

**AR-49 — Structural guard tests where two artefacts must agree.** (DWA 12 §2.1, 12 §2.2)
Mach service name in `Info.plist` and entitlements equals the constant in code; compare the `$(PRODUCT_BUNDLE_PREFIX)` placeholder form, or check the built bundle after the build. ES subscriptions equal the handled event types (`ESInboundAdapter` stops with `fatalError` on an unhandled type). Parse plists with `PropertyListDecoder`; never match a raw line. Where the source file is not in the test target, move the list to a file that is.

**AR-50 — A green run is not proof.** (DWA 11 §7, 12 §4, 12 §5)
Confirm each new `@Suite` appears in the `xcodebuild test` output. A new `Shared/` file is a member of both targets. CI does not run the real ES client, XPC, system-extension activation or code signing, and tests use the stub `Tests/SigningIdentity.swift` instead of the generated production identity. Do not read a green suite as proof of those.

## 9. Supply chain and CI

**AR-51 — No new dependency without a named decision.** (DWA 28 §1)
Do not add a Swift package, a GitHub Action or a Python requirement (`.github/workflows/pages-requirements.txt`) unless the work item or the owner names it. Remove an unused dependency and its dependabot entry.

**AR-52 — Pin build inputs.** (DWA 28 §5, 28 §6)
Every `uses:` is a 40-hex SHA with a `# vX.Y.Z` comment. Any `pip install` uses `--require-hashes`. Each downloaded binary is checked with SHA-256.
Check: `grep -hn "uses:" .github/workflows/*.yml | grep -vE "@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+"` returns nothing.

**AR-53 — Signing secrets stay in a protected environment; push runs are never cancelled.** (DWA 28 §7, 16 §2.2)
Jobs that use signing or notarization secrets declare `environment:` and least-privilege `permissions:`. The signing secrets live in that environment, and the repository settings restrict the environment to `main` and release tags. No `cancel-in-progress: true` on workflows for `main` or tags.

## 10. Decisions and done

**AR-54 — Record hard-to-reverse decisions.** (DWA 20)
A change to the policy signing scheme, the XPC trust model, the MCP tool set, the ES subscription set, a destructive migration, a new table, or anything that changes signature verification adds an ADR in the same PR. ADRs live in `obsidian/clearancekit-obsidian/ClearanceKit/ADRs/<architecture|features|operations|security>/ADR-<A|F|O|S><nn>-<title>.md`. An additive nullable column needs no ADR. Never edit the decision of an accepted ADR; supersede it.

**AR-55 — Before a change to `Shared/` or `XPCProtocol.swift`, list every consumer.** (DWA 22 §7)
Both binaries compile `Shared/`. List the `grep` hits across `clearancekit/`, `opfilter/`, `Shared/` and `Tests/` in the PR.

**AR-56 — Done means all of it.** (DWA 01 §13, 23 §7)
Both targets build. The tests pass and the new tests were seen to fail. The relevant AR rules were checked. The PR body states what was verified, what was not verified (manual-only ES and XPC paths), and what is out of scope.
