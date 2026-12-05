---
id: ADR-F13
domain: features
date: 2026-12-05
status: Accepted
---
# ADR-F13: Store Responsible Process Checks on Each User Rule

## Context

Commit `130739f` (2026-10-15) lets the user configure, for each rule, the list of process signatures that opfilter checks as a responsible process. The list must survive a restart, and the `user_rules` signature must still verify on the first start after the upgrade.

## Options

1. **A new table keyed by rule ID** — keeps `user_rules` unchanged, but a rule then spans two signed tables, and a save must write both in one transaction.
2. **A nullable column on `user_rules`** — the list stays in the row that it belongs to and in the same signature. `NULL` means the default list.
3. **A column with a default JSON array** — every existing row gets the default list as text. The canonical JSON of each existing rule then gains the field, so every existing signature fails.

## Decision

**Option 2.** Migration 014 adds `responsible_process_checks TEXT` with no default. `storedResponsibleProcessChecks` maps `NULL` to the default list, and `columnTextForResponsibleProcessChecks` writes the default list back as `NULL`. `FAARule` encoding omits the field when it holds the default list, so the canonical JSON of an existing rule does not change and its signature still verifies. Any other list, including the empty list, is stored as a JSON array. Migration 014 skips the `ALTER` when the column is already present.

## Consequences

- An upgrade keeps every existing user rule verified.
- A corrupt value in the column makes the loader skip the row, which changes the canonical JSON, so the table loads as suspect.
- A later change to the default list changes the meaning of every `NULL` row. Such a change needs its own migration.
