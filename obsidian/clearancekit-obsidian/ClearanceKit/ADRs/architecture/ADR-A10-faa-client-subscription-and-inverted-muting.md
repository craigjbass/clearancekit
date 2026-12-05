---
id: ADR-A10
domain: architecture
date: 2026-12-05
status: Accepted
extends: ADR-A06, ADR-A09
---
# ADR-A10: FAA Client Subscription Set and Inverted Target-Path Muting

## Context

[[ADR-A06-dual-es-client]] and [[ADR-A09-accept-three-es-client-slot-cost]] record how many ES clients opfilter opens. They do not record which event types the FAA client subscribes to, or which paths generate events. Commits `edbb57d`, `b61c190` and `a0b044b` changed both, with no ADR.

The FAA client (`ESInboundAdapter`) inverts target-path muting (`es_invert_muting(ES_MUTE_INVERSION_TYPE_TARGET_PATH)`). After the inversion, only a muted target generates events. `PathMuteController` owns the mute set.

The target of an exec event is the new executable. With inverted muting, the client got no exec event for a program outside the protected paths. The process tree then kept the fork record of the child, with the path and signing ID of the parent (`edbb57d`).

## Decision

The FAA client subscribes to the list in `ESInboundEventKind.subscribedEventTypes`:

- `AUTH_OPEN`, `AUTH_RENAME`, `AUTH_UNLINK`, `AUTH_LINK`, `AUTH_CREATE`, `AUTH_TRUNCATE`, `AUTH_COPYFILE`, `AUTH_READDIR`, `AUTH_EXCHANGEDATA`, `AUTH_CLONE` for policy enforcement.
- `NOTIFY_FORK`, `NOTIFY_EXEC`, `NOTIFY_EXIT` for the process tree.
- `NOTIFY_WRITE` for XProtect changes.
- `AUTH_MOUNT`, `NOTIFY_MOUNT` so that a new mount point below a wildcard directory is expanded.

The mute set has these parts:

1. `/` as a prefix, for `NOTIFY_EXEC` only. Every exec reaches the process tree. File events stay limited to the protected paths.
2. The XProtect path, for the policy file events and `NOTIFY_WRITE`.
3. Each policy pattern, expanded at single-level wildcards into literal paths (`a0b044b`). Each wildcard directory is muted as a prefix for the namespace events only (`AUTH_CREATE`, `AUTH_RENAME`, `AUTH_LINK`, `AUTH_CLONE`, `AUTH_COPYFILE`). A new entry is expanded on the ES thread before the event is answered.
4. The bundle protection patterns `/Applications` and `/Users/*/Applications`, expanded like policy patterns. The `/Users` directory is therefore always watched for namespace events, so the Applications folder of a user account created after start is covered.

`ESInboundEventKindTests` pins the subscription list and checks that each type has a handler (AR-49).

## Consequences

- opfilter gets one `NOTIFY_EXEC` for every exec on the system. NOTIFY events need no response, so they add no AUTH deadline risk.
- opfilter gets the namespace AUTH events for every path below `/Users`, whatever the policy. Before part 4, this was true only when a rule used `/Users/*`, which most presets do. These events take the hot path and are allowed when no rule applies.
- A change to the subscription list, or to a permanent part of the mute set, needs a new ADR that extends or supersedes this one (AR-54).
