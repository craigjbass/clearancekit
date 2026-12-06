//
//  KeychainItemRemoval.swift
//  opfilter
//
//  Removes every System Keychain item that matches one query.
//

import Foundation
import Security

enum KeychainItemRemovalFailure: Error, Equatable {
    case deleteFailed(OSStatus)
    case itemsRemainAfterMaximumDeletions(Int)
}

struct KeychainItemRemoval {
    /// Earlier builds can leave duplicate items. Each delete call removes at
    /// least one item, so this limit is far above any real duplicate count
    /// and only stops a delete call that never reports the last item.
    static let maximumDeletions = 1_000

    static let systemKeychain = KeychainItemRemoval(deleteItem: { SecItemDelete($0) })

    private let deleteItem: (CFDictionary) -> OSStatus

    init(deleteItem: @escaping (CFDictionary) -> OSStatus) {
        self.deleteItem = deleteItem
    }

    /// Repeats the delete until no matching item is left, so duplicates from
    /// earlier builds are removed too. Returns the number of delete calls that
    /// removed an item.
    @discardableResult
    func removeEveryItem(matching query: [CFString: Any]) throws(KeychainItemRemovalFailure) -> Int {
        for deletedCount in 0..<Self.maximumDeletions {
            switch KeychainLookupStatus(deleteItem(query as CFDictionary)) {
            case .found:
                continue
            case .notFound:
                return deletedCount
            case .failed(let status):
                throw .deleteFailed(status)
            }
        }
        throw .itemsRemainAfterMaximumDeletions(Self.maximumDeletions)
    }
}
