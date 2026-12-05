---
id: ADR-F15
domain: features
date: 2026-12-05
status: Accepted
---
# ADR-F15: Audit Log Writes Denied Access Only by Default

## Context

`PostRespondHandler` wrote one `FILE_ACCESS` line to the unified log for each file-access decision, allowed or denied. Most decisions are allows (`globallyAllowed`, `noRuleApplies`, a rule match), so most lines recorded normal activity. Each line has metadata about a process and a path, also when the sensitive fields are redacted (commit `228b995`). The architecture review (AR-36) asked whether opfilter must write the allow lines.

## Options

1. **Keep a line for each decision** — no change; the unified log keeps a large volume of allow lines with process metadata.
2. **Write denied access only, with no setting** — less log volume; an administrator who needs a full record of access has no way to get it.
3. **Write denied access only by default, with a setting that turns allow lines on** — less log volume by default; an administrator or a user can get the full record.

## Decision

**Option 3.** The owner decided that allow lines are opt-in.

- `PostRespondHandler` always writes a line for a denied decision. It writes a line for an allowed decision only when the effective `AuditLogAllowDecisions` value is `logged`.
- The user value is the `audit_log_allow_decisions_logged` feature flag (`FeatureFlagID.auditLogAllowDecisionsLogged`). opfilter signs the flag with the other feature flags. When the row is absent, the value is `omitted`. A suspect feature flag table also gives `omitted`.
- The managed preference `AuditLogAllowDecisions` (a plist boolean) overrides the user value. A value that is not a plist boolean gives `omitted`.
- The app shows the **Log Allowed Access in System Log** toggle in Setup, below **Show Paths in System Log**. A change needs Touch ID. The toggle is disabled when the profile sets the value.
- XPC: the new selector `setAuditLogAllowDecisions` (the reply is an `AuditLogAllowDecisionsChangeOutcome`) and the new push `auditLogAllowDecisionsUpdated`. No existing selector changes (AR-16).
- The ClearanceKit event view is not changed. It still gets an event for each decision.

The setting uses no migration. The feature flag row is written by the first user change, as for `audit_log_sensitive_fields_public`. A migration that inserts a row into `feature_flags` changes the content of a table that is already signed, and the signature check then marks the table as suspect.

## Consequences

- After an upgrade, the unified log has no `FILE_ACCESS` line for an allowed access until a user or a profile turns the setting on. A tool that counts allow lines from the unified log must turn the setting on.
- Denied access is always in the unified log, whatever the setting.
- The `opfilter started` log line shows the effective value as `auditLogAllowDecisions=omitted` or `auditLogAllowDecisions=logged`.
