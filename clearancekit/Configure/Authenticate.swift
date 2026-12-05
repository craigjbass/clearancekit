//
//  Authenticate.swift
//  clearancekit
//

/// A function that authenticates the user before a sensitive mutation is applied.
/// The `reason` string is shown in the Touch ID / password prompt.
typealias Authenticate = @Sendable (String) async throws -> Void
