//
//  AccountNameResolver.swift
//  opfilter
//
//  Looks up the user and group names that the audit log writes.
//

import Foundation

struct AccountNameResolver {
    let userName: (uid_t) -> String
    let groupName: (gid_t) -> String

    static let system = AccountNameResolver(
        userName: { uid in
            guard let entry = getpwuid(uid) else { return "\(uid)" }
            return String(cString: entry.pointee.pw_name)
        },
        groupName: { gid in
            guard let entry = getgrgid(gid) else { return "\(gid)" }
            return String(cString: entry.pointee.gr_name)
        }
    )
}
