---
id: ADR-F17
domain: features
date: 2026-12-05
status: Accepted
---
# ADR-F17: MCP Tool for a Per-Event Log

## Context

The MCP tool `list_events` (ADR-F10) groups the events in the app's event buffer by `teamID:signingID`. For each group it gives the counts, one process path and up to five deny patterns. The summary is for one task: find the signing IDs to add to a rule.

`FolderOpenEvent` also carries the PID, the UID, the time, the event ID, the ancestors, the responsible process, the matched rule ID and the jailed rule ID. `list_events` does not show these fields. An agent that investigates a deny (`.claude/commands/denials.md`) got these fields from the unified audit log and from `ps`. The audit log does not give the responsible process, and `ps` gives nothing for a process that exited.

## Options

1. **Add the fields to each deny pattern in `list_events`** — the summary stays bounded, but it shows one example event per pattern, not the sequence of events.
2. **Add a mode parameter to `list_events`** — one parameter switches between the grouped summary and a per-event log. The mode changes the unit of output, the sort order and the meaning of `limit`. AR-09 does not permit a parameter that selects between two behaviours.
3. **Add a separate read-only tool, `list_event_log`** — one entry per event, newest first, with every field of `FolderOpenEvent`.

## Decision

**Option 3.** The owner chose a separate tool.

- `list_event_log` takes `path_prefix` (the same `*` wildcard match as `list_events`, on the primary path) and `limit` (`MCPListLimit`, 1 to 1000, default 200).
- The tool filters before it applies the limit (AR-38). The first line states the total, the number shown and the number that the limit leaves out (AR-23).
- `clearancekit/MCP/MCPEventLog.swift` formats the entries. `MCPEventLogTests` pins the text.
- `list_events` does not change.
- The tool reads only the app's event buffer. The tool has no write path and needs no Touch ID after `initialize`. AR-20 is unchanged.

## Consequences

- The MCP tool set has ten tools: seven that are always available, and the three quiet list tools that the Setup toggle controls (ADR-F16). `list_event_log` is always available. `MCPToolNameTests` and `MCPToolAvailabilityTests` pin the set (AR-21).
- An MCP client can read the PID, UID, ancestor paths and signatures, and responsible process of each event in the buffer. `list_events` already gave the process paths and file paths, so the new fields add process ancestry and user IDs to what a connected client can read.
- An entry has no PID for the ancestors or for the responsible process, because `AncestorInfo` and `FolderOpenEvent` do not carry them.
- The event buffer keeps a limited number of events. Older events are only in the unified audit log.
