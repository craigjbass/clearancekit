//
//  JailSubscriptionTests.swift
//  clearancekitTests
//

import Testing
import Foundation

@Suite("JailSubscription")
struct JailSubscriptionTests {

    private let managedRule = JailRule(
        name: "Confine Example Tool",
        source: .mdm,
        jailedSignature: ProcessSignature(teamID: "TEAM1", signingID: "com.example.tool"),
        allowedPathPrefixes: ["/tmp"]
    )

    private let userRule = JailRule(
        name: "Confine Example App",
        jailedSignature: ProcessSignature(teamID: "TEAM2", signingID: "com.example.app"),
        allowedPathPrefixes: []
    )

    @Test("no jail rules at start does not subscribe")
    func noRulesAtStartDoesNotSubscribe() {
        var subscription = JailSubscription()

        let change = subscription.change(for: [])

        #expect(change == .unchanged)
    }

    @Test("the first jail rule subscribes")
    func firstRuleSubscribes() {
        var subscription = JailSubscription()

        let change = subscription.change(for: [managedRule])

        #expect(change == .subscribe)
    }

    @Test("more jail rules while subscribed do not subscribe again")
    func moreRulesWhileSubscribedDoNotSubscribeAgain() {
        var subscription = JailSubscription()
        _ = subscription.change(for: [managedRule])

        let change = subscription.change(for: [managedRule, userRule])

        #expect(change == .unchanged)
    }

    @Test("removing the last jail rule unsubscribes")
    func removingLastRuleUnsubscribes() {
        var subscription = JailSubscription()
        _ = subscription.change(for: [managedRule])

        let change = subscription.change(for: [])

        #expect(change == .unsubscribe)
    }

    @Test("no jail rules while unsubscribed does not unsubscribe again")
    func noRulesWhileUnsubscribedDoesNotUnsubscribeAgain() {
        var subscription = JailSubscription()
        _ = subscription.change(for: [managedRule])
        _ = subscription.change(for: [])

        let change = subscription.change(for: [])

        #expect(change == .unchanged)
    }

    @Test("a jail rule after the last one was removed subscribes again")
    func ruleAfterLastRemovedSubscribesAgain() {
        var subscription = JailSubscription()
        _ = subscription.change(for: [managedRule])
        _ = subscription.change(for: [])

        let change = subscription.change(for: [userRule])

        #expect(change == .subscribe)
    }
}
