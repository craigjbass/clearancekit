---
id: ADR-F18
domain: features
date: 2026-12-10
status: Accepted
supersedes: ADR-F06 (opt-in switch and unconditional subscription only), ADR-A06 (runtime jail switch only)
---
# ADR-F18: Jail Enforcement Follows the Jail Rules

## Context

ADR-F06 made the jail an opt-in feature. opfilter started the jail ES client only when the file `/Library/Application Support/clearancekit/jail-enabled` was present. The XPC method `setJailEnabled` wrote and removed that file.

Commit `24b69cb` removed the jail switch from the GUI. opfilter still checked the flag file. Nothing else wrote the file. On a new install, opfilter loaded the managed `JailRules` and the user jail rules and showed them in the GUI, but did not enforce them.

`setJailEnabled` asked for no Touch ID. A client that passed `ConnectionValidator` could remove the flag and stop all jail enforcement, including the managed rules.

ADR-F06 also made the jail client subscribe to all of its events at start. A machine with no jail rules then received every file auth event, fork, exec and exit on the jail client.

## Options

1. **Always start the jail client and always subscribe.** Every machine sends all jail events to opfilter, also with no jail rules.
2. **Subscribe only while at least one jail rule exists.** A machine with no jail rules receives no jail events. A managed or user rule starts the enforcement.
3. **Option 2, then process mute inversion**, so only jailed processes send file auth events. This is a separate change.

## Decision

**Option 2.** The owner chose option 2.

- opfilter creates the jail ES client at start with no subscriptions.
- `JailSubscription` (`opfilter/EndpointSecurity/JailSubscription.swift`) decides the change for each new merged rule set: subscribe on the first rule, unsubscribe when the last rule goes, otherwise no change. `JailSubscriptionTests` pins the decisions.
- `ESJailAdapter.updateJailRules` applies the change with `es_subscribe` or `es_unsubscribe_all`. On unsubscribe, the adapter clears the jailed-process map.
- The adapter does not call `es_delete_client`. A file auth message that is still queued then always responds on a client that exists.
- The flag file, `isJailEnabled` and the GUI-side switch state are removed.
- The selectors `setJailEnabled` and `jailEnabledUpdated` stay in `XPCProtocol.swift` (AR-16). opfilter replies `false` to `setJailEnabled` and logs the refusal. opfilter no longer sends `jailEnabledUpdated`. The app ignores the push.
- The start log line `jail=` shows `on` when the merged jail rules are not empty.

## Consequences

- Managed `JailRules` are enforced as soon as the profile is present and opfilter reloads the managed preferences. No local switch can turn them off.
- A machine with no jail rules has no jail event cost.
- A machine with jail rules has the same cost as before: every file auth event system-wide reaches the jail client, and the allow for a process that is not jailed has no cache flag. Option 3 can reduce this cost.
- A process that already runs when the first rule is added is found by the sweep timer within 10 seconds, the same as at opfilter start.
- A `jail-enabled` file on an upgraded machine stays on disk. opfilter does not read it.
