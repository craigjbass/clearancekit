---
id: ADR-S07
domain: security
date: 2026-12-05
status: Accepted
---
# ADR-S07: XPC Authorization Stays at the Connection Level

## Context

`docs/architecture-rules.md` rule AR-14 asks for one authorization decision per `ServiceProtocol` selector, with a guard test that covers every selector.

opfilter authorizes per connection. `ConnectionValidator` (ADR-S03) accepts a connection when the client has an Apple-anchored signature with the ClearanceKit team ID, the ClearanceKit bundle ID prefix, and none of the forbidden entitlements. After that check, the client can call every `ServiceProtocol` method. This includes methods that weaken protection: `setBundleProtectionEnabled(false)`, `removeRule`, `removeJailRule` and `resolveSignatureIssue(approved:)`.

The architecture review of 2026-12-05 reported this as an AR-14 finding. Touch ID for policy changes (ADR-S02) runs in the GUI. opfilter does not check that the user approved a change.

## Options

1. **Per-selector table with user-presence proof.** Each selector is marked read, write or protection-weakening. Weakening selectors need a Touch ID proof that opfilter verifies.
2. **Per-selector table, connection check only.** Add the table and the guard test, and keep `ConnectionValidator` as the only gate.
3. **Keep connection-level authorization.** The signed ClearanceKit GUI is the only trusted caller.

## Decision

Option 3. The signed ClearanceKit GUI is the only trusted XPC caller. `ConnectionValidator` stays the only XPC authorization gate, and opfilter does not decide per selector.

## Consequences

- A process that passes `ConnectionValidator` can call every `ServiceProtocol` method without user presence. Only binaries signed by the ClearanceKit team, with the ClearanceKit bundle ID prefix and without the forbidden entitlements, pass that check.
- The Touch ID prompts of ADR-S02 protect the GUI flow only. They do not protect the XPC surface.
- AR-14 findings about missing per-selector decisions are closed by this ADR. A later change to this model supersedes this ADR.
