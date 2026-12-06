---
id: ADR-S08
domain: security
date: 2026-12-06
status: Accepted
---
# ADR-S08: Replace Keychain Items That Belong to Another opfilter Build

## Context

The ACL of each opfilter keychain item names the code signature of the build that created the item (ADR-S01, ADR-S04). These items are the policy signing key, the ACL migration version item and the epoch ratchet items. A build with a different code signature cannot read these items. An example is a development build from another Mac.

The legacy System Keychain returns `errSecInteractionNotAllowed` or `errSecAuthFailed` when the item ACL does not list the running code. Before this change, opfilter read the ACL migration version as unreadable and skipped the migration. The signing key was not readable either. Signing failed, every signed table loaded as suspect on every start, and the user could not approve the tables, because approval signs them. A version update keeps the item ACL, so a new version item did not fix the state.

## Options

1. **Leave the items.** Every signed table stays suspect and cannot be approved until the user deletes the items by hand.
2. **Replace the items when the ACL version item belongs to another build.** Delete both halves of the signing key, the epoch ratchet items and the ACL version item. Then create a key and a version item that this build owns.
3. **Replace the items on any keychain read failure.**

## Decision

Option 2. `PolicySigner` maps `errSecInteractionNotAllowed` and `errSecAuthFailed` on the ACL version read to `AclVersionReadFailure.ownedByAnotherBuild`. `Database.migrateAclIfNeeded` then removes the signing key, the epochs and the version item, in that order. The key goes first, so no signature of the old key verifies after its epochs are gone. Then `Database.migrateAclIfNeeded` creates a key and records the current ACL version. Any other read failure is `.unreadable`, and opfilter changes nothing (AR-19).

opfilter does not re-sign the tables after the takeover. The old key is gone, so no table verifies. Each signed table loads as suspect one time, stays fail-closed (AR-19), and the user approves or rejects the tables in the GUI. The approval signs the tables with the new key.

A key rotation now deletes both halves of the signing key. Before, each rotation left the public half in the System Keychain.

## Consequences

- A root process that can replace the ACL version item with an item of another build can make opfilter replace the signing key. The result is a fail-closed state: every signed table is suspect until the user decides. An old signed snapshot does not verify with the new key, so the removal of the epoch ratchet does not allow a replay.
- A removal failure stops the takeover before the ACL version item is removed. The next start runs the takeover again. If the signing key removal fails, the epochs stay.
- If the System Keychain returns `errSecInteractionNotAllowed` for a reason other than the item ACL, opfilter also replaces the items. The tables are then suspect one time, and the user must approve them.
