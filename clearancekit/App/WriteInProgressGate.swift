//
//  WriteInProgressGate.swift
//  clearancekit
//

import Combine

/// Lets one write run at a time. A Save click that arrives while a write runs
/// is ignored, and `isWriting` lets the view disable its controls.
@MainActor
final class WriteInProgressGate: ObservableObject {
    @Published private(set) var isWriting = false

    func run(_ write: () async -> Void) async {
        guard !isWriting else { return }
        isWriting = true
        defer { isWriting = false }
        await write()
    }
}
