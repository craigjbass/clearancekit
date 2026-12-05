---
id: ADR-A11
domain: architecture
date: 2026-12-05
status: Accepted
extends: ADR-A03
---
# ADR-A11: Push Active Jailed Processes to Subscribed Clients

## Context

The Processes view in the app called `fetchActiveJailedProcesses` once each second. Each call made opfilter enumerate the jailed PIDs with `ProcessEnumerator`, also when no process entered or left the jail. Rule AR-40 says that the app gets opfilter state from a push, and that a timer drives local state only.

A test with an anonymous `NSXPCListener` (two `@objc` protocols, one with an extra selector) showed this behaviour of `NSXPCConnection`:

- When a process receives a message for a selector that its exported interface does not contain, the connection is invalidated. Both ends get `NSXPCConnectionInvalid` (4099) or `NSXPCConnectionInterrupted` (4097). Later messages on that connection are not delivered.
- The behaviour is the same in both directions: an app that calls an unknown `ServiceProtocol` selector, and opfilter that calls an unknown `ClientProtocol` selector.
- `@objc optional` does not help. The receiver decodes against the protocol that it was compiled with, and an older binary does not contain the new selector at all.

The app and opfilter can run different builds (AR-16). The build identity that opfilter reports in `fetchVersionInfo` is a git commit hash, so it has no order. A "newer than" check is not possible.

## Decision

1. `ClientProtocol` gets `activeJailedProcessesUpdated(_ processes: [RunningProcessInfo])`. The push carries the complete list of active jailed processes.
2. `ServiceProtocol` gets `beginActiveJailedProcessStream(withReply:)`. The call subscribes the connection for the life of the connection and replies with the current list. The subscription and the reply snapshot run in one block on the server queue.
3. opfilter sends the push only to connections that called `beginActiveJailedProcessStream` (`EventBroadcaster.activeJailedProcessStreamClients`). An older app never calls the selector, so it never receives the unknown push.
4. The app calls `beginActiveJailedProcessStream` only when the opfilter build is the same commit as the app build (`ActiveJailedProcessSource`, a trailing `+` is ignored). For a different build, the app calls `fetchActiveJailedProcesses` once on connect and does not receive pushes. The list then changes on reconnect or when the user selects retry.
5. `ESJailAdapter` calls `onJailedProcessSetChanged` when the jailed-process map changes: fork or exec into the jail, exit of a jailed process, sweep, cascade, and `stop()`. `CoalescingChangeNotifier` turns a burst of calls into one push 500 ms after the first call. opfilter enumerates the jailed PIDs only when a client has subscribed.
6. `fetchActiveJailedProcesses` stays for at least one release (AR-16). The app also uses the selector for a different opfilter build and for the one read before an extension update or deactivation.

## Consequences

- The Processes view has no timer. The list changes only from the read on connect, a retry, or a push.
- A new app with an older opfilter shows the list from connect time until the next reconnect. The app already shows the outdated-extension banner in this state.
- A new push selector for an older app needs a subscription call, the same as this decision. A push that opfilter sends to all clients breaks the connection of every older app.
- EXISTING BUG: `disabledBaselineAllowlistUpdated` and `auditLogPrivacyUpdated` are sent to all clients in `pushPolicySnapshot`. An app built before those selectors loses its connection on each resync. This ADR does not change that code.
- `fetchProcessList` and `fetchProcessTree` are reads on request (process picker, process tree view), not polls, and stay as they are.
