---
id: ADR-F16
domain: features
date: 2026-12-06
status: Accepted
supersedes: ADR-F10 (tool list only)
---
# ADR-F16: MCP Quiet List Tools Behind a Setup Toggle

## Context

ADR-F10 lists the MCP tools: `list_events`, the rule tools and `list_presets`. The MCP server could not read or change the quiet list, so an agent could not stop the deny notifications for a process (PR #191). On `main`, `MCPToolName.swift` named the quiet list as a capability kept out of MCP.

A quiet list entry does not change a decision. opfilter still denies the access and writes the audit line. The entry stops only the deny notification. An agent that can add a quiet entry can therefore stop the notifications for its own denied access, and the user does not see the denies.

## Options

1. **Keep the quiet list out of MCP** — no new risk; an agent cannot help the user quiet a noisy process.
2. **Expose the quiet list tools always** — simple; every connected agent can stop the deny notifications for any process, including itself.
3. **Expose the quiet list tools only when the user turns on a Setup toggle that is off by default** — the user decides; MCP cannot change the toggle.

## Decision

**Option 3.** The owner decided that the quiet list tools are opt-in.

- The MCP server adds three tools: `list_quiet_entries`, `add_quiet_entry` and `remove_quiet_entry`. `add_quiet_entry` and `remove_quiet_entry` change user entries only and need Touch ID through `QuietListStore`.
- The MCP-only constraints are in `MCPQuietListChange.swift` and AR-22: a wildcard signature is refused; a request names exactly one target (`signature` or `process_path`); `process_path` is absolute; a process that an entry already quiets is refused.
- The setting is the `mcp_quiet_list_tools_enabled` feature flag (`FeatureFlagID.mcpQuietListToolsEnabled`). opfilter signs the flag with the other feature flags. When the row is absent, the value is `disabled`. A suspect feature flag table also gives `disabled`.
- When the value is not `enabled`, `tools/list` leaves out the three tools, and a call to one of them returns the `quietListToolsDisabled` failure. Before opfilter pushes the value, the app treats the tools as disabled.
- The app shows the **Let AI Agents Change the Quiet List** toggle in Setup. A change needs Touch ID. No MCP tool reads or changes the toggle.
- XPC: the new selector `setMCPQuietListToolsAccess` (the reply is an `MCPQuietListToolsChangeOutcome`) and the new push `mcpQuietListToolsAccessUpdated`. No existing selector changes (AR-16).

The setting uses no migration, for the reason in ADR-F15: a migration that inserts a row into `feature_flags` changes a signed table.

The rest of ADR-F10 is not changed.

## Consequences

- After an upgrade, an agent sees the same tools as before until the user turns on the toggle.
- When the toggle is on, a connected agent can stop the deny notifications for any process that it can name, including itself. opfilter still denies and logs the access, and the Events window shows quiet denies when the user turns on **Show quiet list processes**.
- The `opfilter started` log line shows the value as `mcpQuietListTools=disabled` or `mcpQuietListTools=enabled`.
