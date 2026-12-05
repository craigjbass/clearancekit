---
id: ADR-F14
domain: features
date: 2026-12-05
status: Accepted
---
# ADR-F14: Signed Table for User-Disabled Baseline Allowlist Entries

## Context

Baseline global allowlist entries skip every file access rule. Finder is a baseline entry, so a program with Automation permission can tell Finder to copy a protected file (GHSA-xf4r-rwwj-3896). Commit `0b8d262` adds the managed preference `DisabledBaselineAllowlist`. Commit `1d00335` lets the user disable a baseline entry in the app. opfilter must keep the user list across restarts, and a change to the list on disk must not go unseen.

## Options

1. **A column on an existing table** — no existing table holds baseline entries, because the baseline list is compiled into opfilter.
2. **A new signed table of signing IDs** — `user_disabled_baseline_allowlist (signing_id TEXT PRIMARY KEY)`, signed as a whole like each other user table.
3. **An unsigned preference file** — simple, but any root process can change the list with no trace.

## Decision

**Option 2.** Migration 015 creates `user_disabled_baseline_allowlist` with `CREATE TABLE IF NOT EXISTS`. The canonical JSON is the sorted array of signing IDs. The table has its own `data_signatures` row and epoch. `PolicyRepository.mergedAllowlist` leaves out each baseline entry whose signing ID is in the managed list or in the user list.

A suspect signature counts as "every baseline entry disabled" (AR-19). A tampered list can only remove protection by enabling an entry again, so the restrictive reading is the safe one.

## Consequences

- The user list survives restarts and is covered by the signature and the epoch ratchet.
- A suspect table turns off every baseline entry until the user saves the list again. Processes such as Finder then get the normal rule checks, which can deny more file access than the user expects.
