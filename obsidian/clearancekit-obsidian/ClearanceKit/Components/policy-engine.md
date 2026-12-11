# Policy Engine

The policy engine is the decision-making core of ClearanceKit. It lives in `Shared/CEL/`, `Shared/FAAPolicy.swift` and `Shared/GlobalAllowlist.swift` as pure Swift — no imports of `EndpointSecurity`, `Foundation` file I/O, or any other adapter framework. Every rule is a `CELRuleDefinition`. Every file-access decision opfilter emits is the return value of `CELPolicy.decide`, after the allowlist checks.

## `Shared/FAAPolicy.swift` — domain types

### `ProcessSignature`

```swift
public struct ProcessSignature: Codable, Equatable, Hashable {
    public let teamID: String
    public let signingID: String
}
```

Serialised as the single string `"teamID:signingID"`. Wildcards `*` match any team or any signing ID; `"apple"` is the sentinel team ID for Apple platform binaries (which carry an empty team ID in their ES audit token). See [[ADRs/architecture/ADR-A05-process-signature-identity]].

### `CELRuleDefinition`

`CELRuleDefinition` (in `Shared/CEL/CELRuleDefinition.swift`) is the one rule model in storage, XPC, the app, MCP and enforcement. A rule has:

- `id` — a stable UUID. The policy-signing system uses it as a key. Always generate it with `uuidgen`. The UUIDs of the built-in rules are reserved.
- `title`, `description` and `mitre` — display text and technique IDs.
- `appliesPath` — a path pattern. It supports the wildcards in [[ADRs/features/ADR-F07-wildcard-matching]]: `*` within a component, `**` across components, `?` for a single character. A pattern that `PathPatternValidator` rejects makes the rule listed and not enforced.
- `appliesWhen` — an optional CEL condition.
- `evaluate` — a CEL expression that returns the decision.
- `authorizationSessionSeconds` and `doubleStarParentMatching`.

`FAARule` is a draft type for the form editor and for the translation of old stored rules and the deprecated `FAAPolicy` key (`FAARuleTranslator`). Write-only rules ([[ADRs/features/ADR-F05-write-only-rules]]) are CEL conditions on the access kind.

### `PolicyDecision`

An enum of outcomes:

- `.globallyAllowed`
- `.noRuleApplies` — default allow
- `.allowed(ruleID, ruleName, ruleSource, matchedCriterion)`
- `.denied(ruleID, ruleName, ruleSource, allowedCriteria)`
- `.jailAllowed(ruleID, ruleName, matchedPrefix)`
- `.jailDenied(ruleID, ruleName, allowedPrefixes)`

Each case carries the data needed to log the decision without any further lookup. `PolicyDecision.isAllowed` drives the `es_respond_*` call; `.reason`, `.policyName`, `.policySource`, `.matchedRuleID`, and `.jailedRuleID` feed the `FolderOpenEvent` pushed to the GUI.

## `Shared/GlobalAllowlist.swift` — bypass tier

```swift
public struct AllowlistEntry: Identifiable, Codable {
    public let id: UUID
    public var signingID: String       // "" = path-based entry (any signing ID); "*" = wildcard for any signing ID
    public var processPath: String
    public var platformBinary: Bool    // true → teamID must be "apple"
    public var teamID: String          // additional team constraint
}
```

`AllowlistEntry.matches(processPath:signingID:teamID:)` is the only matching function. An empty `signingID` means the entry is path-based — it matches any signing ID for the given `processPath`. A `signingID` of `"*"` is an explicit wildcard that matches any signing ID regardless of path. `AncestorAllowlistEntry` has the same shape and matching semantics but walks the full ancestor chain in `isGloballyAllowedByAncestry` via `matchesAncestor(path:signingID:teamID:)`. The matcher explicitly supports `signingID == "*"` so MDM operators can bless every binary from a team without enumerating bundle IDs.

Four tiers, first-match-wins, merged in `PolicyRepository.mergedAllowlist()`:

1. `baselineAllowlist` — compiled-in Apple system processes required for macOS to boot and function.
2. XProtect remediator entries — dynamically enumerated from `/Library/Apple/System/Library/CoreServices/XProtect.app` and refreshed whenever the kernel signals a change to that directory.
3. Managed entries from `/Library/Managed Preferences/uk.craigbass.clearancekit.plist`.
4. User entries from the signed SQLite database.

See [[ADRs/features/ADR-F02-global-allowlist]].

## `PolicyRepository` — merging and persistence

`opfilter/Policy/PolicyRepository.swift` is the adapter that turns the tiers into the merged views the filter consumes:

- The merged CEL rules are `builtinCELRules`, then the managed rules (the translated `FAAPolicy` rules, then `CELRules`), then the user rules. The built-in tamper-protection rules (for `/Library/Application Support/clearancekit` and `/etc/pam.d`) have reserved UUIDs, so a later entry cannot replace them.
- `mergedAllowlist()` — returns `baselineAllowlist + xprotectEntries + managedAllowlist + userAllowlist`.
- `mergedAncestorAllowlist()` — same merge, for ancestor entries.
- `mergedJailRules()` — merge of managed and user jail rules.

It conforms to the `PolicyDatabaseProtocol` seam declared in the same file and loads each tier via `DatabaseLoadResult<T>`:

- `.ok(entries)` — signature verified, entries installed.
- `.suspect(entries)` — signature failed. The suspect contents of the user rules, allowlist, ancestor allowlist, quiet list, jail rules, bundle updaters, disabled baseline list and feature flags are held in `pendingSuspect*` state and sent to the GUI in one `SignatureIssueNotification`. Until the user decides, each table fails closed: suspect rules and jail rules apply with no allowed paths, every baseline allowlist entry is disabled, feature flags use their protective values, and the other tables apply no suspect entries. Approve (Touch ID) re-signs each suspect table as it is. Reject writes each suspect table as empty; an empty feature flag table gives the protective value of each flag. A table that verified keeps its rows.

## `PolicySigner` — EC-P256 signing

`opfilter/Policy/PolicySigner.swift` signs the canonical JSON of each tier with an EC-P256 key:

- The key lives in the System Keychain with a `SecAccess` ACL that restricts usage to the opfilter binary. Another process running as root cannot use the key unless it also presents the right code-signing identity.
- The Secure Enclave is intentionally not used. The SE is reached via the `com.apple.ctkd.token-client` per-user LaunchAgent, which is not accessible from system-extension context.
- The signing algorithm is `ecdsaSignatureMessageX962SHA256`.
- `Database.canonicalRulesJSON` must produce byte-identical output across builds for the same rule set. That is why `CELRuleDefinition` omits an absent `doubleStarParentMatching` when it encodes.

Rationale in [[ADRs/security/ADR-S01-ec-p256-policy-signing]].

## Evaluation steps

1. `isGloballyAllowed(allowlist:, processPath:, signingID:, teamID:)` — if the immediate process matches any allowlist tier, return `.globallyAllowed`.
2. `isGloballyAllowedByAncestry(ancestorAllowlist:, ancestors:)` — if any ancestor matches, return `.globallyAllowed`.
3. `CELPolicy.decide(_:)` — walk the merged CEL rule set.

### Rule selection inside `CELPolicy`

- Filter to rules whose `appliesPath` matches the request path via `pathIsProtected`.
- Sort by path specificity (number of path components, descending), then rules with an `appliesWhen` condition first, then by original order.
- Walk the sorted list. A rule whose `appliesWhen` condition does not hold is skipped. The first rule whose condition holds (or that has no condition) returns its decision from `evaluate`. An error in an expression gives a failed decision for that rule.
- If no rule covers the path, return `.noRuleApplies`.

For rename, link, copyfile, exchangedata and clone events the adapter also passes a `secondaryPath`. `CELPolicy` decides both and returns the more restrictive result. For an operation on a directory (`OperationReach.subtree`), the decision of every rule beneath the path counts as a write.

`CELDecidingPolicy` builds the policy from the built-in, managed and user rules. It lists a rule with a reserved UUID or an invalid path and leaves the rule out of the policy. A rule with an invalid `appliesWhen` or `evaluate` expression is listed and enforced as deny-all on its path.

## Lazy ancestry

`CELPolicyRequest` carries `processAncestors` and `responsibleAncestors` closures rather than concrete ancestor data. The policy calls a closure only if the allowlist requires ancestry or if a matching rule's CEL expression reads ancestry. This is what allows the two-stage pipeline to short-circuit on the hot path and defer process-tree waits to the slow path. See [[ADRs/features/ADR-F01-process-ancestry-tracking]] and [[ADRs/architecture/ADR-A07-two-stage-file-auth-pipeline]].
