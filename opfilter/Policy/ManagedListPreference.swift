//
//  ManagedListPreference.swift
//  opfilter
//
//  The result of reading one managed preference that holds an array of
//  dictionaries (FAAPolicy, GlobalAllowlist, JailRules).
//

import Foundation
import os

private let logger = Logger(subsystem: "uk.craigbass.clearancekit.opfilter", category: "managed-config")

enum ManagedListPreference<Entry> {
    case absent
    case entries([Entry])
    case malformed

    func resolved(keeping previous: [Entry]) -> [Entry] {
        switch self {
        case .absent:
            return []
        case .entries(let entries):
            return entries
        case .malformed:
            return previous
        }
    }
}

func parseManagedList<Entry>(_ preferenceValue: Any?, entry parseEntry: ([String: Any]) -> Entry?) -> ManagedListPreference<Entry> {
    guard let preferenceValue else { return .absent }
    guard let items = preferenceValue as? [Any] else { return .malformed }
    return .entries(items.compactMap { item in
        guard let dictionary = item as? [String: Any] else {
            logger.error("ManagedListPreference: Skipping an item that is not a dictionary")
            return nil
        }
        return parseEntry(dictionary)
    })
}

func parseManagedPolicy(_ preferenceValue: Any?) -> ManagedListPreference<FAARule> {
    parseManagedList(preferenceValue, entry: parseManagedPolicyRule)
}

func parseManagedAllowlist(_ preferenceValue: Any?) -> ManagedListPreference<AllowlistEntry> {
    parseManagedList(preferenceValue, entry: parseManagedAllowlistEntry)
}

func parseManagedJailRules(_ preferenceValue: Any?) -> ManagedListPreference<JailRule> {
    parseManagedList(preferenceValue, entry: parseManagedJailRule)
}

func parseManagedCELRules(_ preferenceValue: Any?) -> ManagedListPreference<CELRuleDefinition> {
    parseManagedList(preferenceValue, entry: parseManagedCELRule)
}
