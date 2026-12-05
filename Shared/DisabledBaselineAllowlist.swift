//
//  DisabledBaselineAllowlist.swift
//  Shared
//

public enum BaselineEntryState: Equatable {
    case enabled
    case disabledByUser
    case disabledByManagedProfile
}

public struct DisabledBaselineAllowlist: Codable, Equatable, Sendable {
    public let managedSigningIDs: Set<String>
    public let userSigningIDs: Set<String>

    public init(managedSigningIDs: Set<String>, userSigningIDs: Set<String>) {
        self.managedSigningIDs = managedSigningIDs
        self.userSigningIDs = userSigningIDs
    }

    public static let none = DisabledBaselineAllowlist(managedSigningIDs: [], userSigningIDs: [])

    public var allSigningIDs: Set<String> {
        managedSigningIDs.union(userSigningIDs)
    }

    public func state(ofSigningID signingID: String) -> BaselineEntryState {
        if managedSigningIDs.contains(signingID) { return .disabledByManagedProfile }
        if userSigningIDs.contains(signingID) { return .disabledByUser }
        return .enabled
    }
}
